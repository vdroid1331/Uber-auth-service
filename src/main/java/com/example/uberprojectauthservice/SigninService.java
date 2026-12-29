package com.example.uberprojectauthservice;

import com.example.contracts.App;
import com.fasterxml.jackson.annotation.JsonInclude;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.util.List;

@Service
class SigninService {

    enum Next {
        /** Scan the secret with an authenticator app, then send a code from it. */
        SET_UP_TOTP,
        ENTER_TOTP
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    record SigninView(Next next, String challenge, String totpSecret, String totpUri, List<String> recoveryCodes, AccountService.AccountView account) {
    }

    /** {@code tokens} is empty while a second step is still needed. */
    record Result(SigninView view, Sessions.Tokens tokens) {
    }

    private static final String FAILED = "signin-failed";
    private static final int MAX_FAILED = 10;
    private static final Duration LOCKOUT = Duration.ofMinutes(15);

    private final UserAccountRepository accounts;
    private final AccountService accountService;
    private final PasswordEncoder passwordEncoder;
    private final Sessions sessions;
    private final OneTimeTokens oneTimeTokens;
    private final Totp totp;
    private final RateLimiter limiter;
    private final String unknownAccountHash;

    SigninService(UserAccountRepository accounts, AccountService accountService, PasswordEncoder passwordEncoder, Sessions sessions,
                  OneTimeTokens oneTimeTokens, Totp totp, RateLimiter limiter) {
        this.accounts = accounts;
        this.accountService = accountService;
        this.passwordEncoder = passwordEncoder;
        this.sessions = sessions;
        this.oneTimeTokens = oneTimeTokens;
        this.totp = totp;
        this.limiter = limiter;
        this.unknownAccountHash = passwordEncoder.encode(Secrets.token());
    }

    Result signIn(App app, Requests.Signin request, Sessions.Client client) {
        String email = AccountService.normalise(request.email());
        limiter.count("signin-ip", client.ip(), 60, Duration.ofMinutes(1));
        limiter.check(FAILED, email, MAX_FAILED);
        UserAccount account = accounts.findByEmail(email).orElse(null);
        // Always compare, so an unknown email takes as long as a wrong password
        boolean matches = passwordEncoder.matches(request.password(), account == null ? unknownAccountHash : account.getPasswordHash());
        if (!matches || account == null || !account.isActive() || account.rolesFor(app).isEmpty()) {
            limiter.add(FAILED, email, LOCKOUT);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Wrong email or password.");
        }
        if (app != App.ADMIN) {
            limiter.clear(FAILED, email);
            return signedIn(account, app, client, null);
        }
        String challenge = oneTimeTokens.createLink(account.getId(), OneTimeTokens.Purpose.SECOND_FACTOR, Duration.ofMinutes(5));
        if (account.isTotpEnabled()) {
            return new Result(new SigninView(Next.ENTER_TOTP, challenge, null, null, null, null), null);
        }
        String secret = totp.startSetup(account.getId());
        return new Result(new SigninView(Next.SET_UP_TOTP, challenge, secret, Totp.uri(email, secret), null, null), null);
    }

    Result secondStep(Requests.SecondStep request, Sessions.Client client) {
        limiter.count("signin-ip", client.ip(), 60, Duration.ofMinutes(1));
        UserAccount account = oneTimeTokens.peek(OneTimeTokens.Purpose.SECOND_FACTOR, request.challenge())
                .flatMap(accounts::findById).filter(UserAccount::isActive)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Please sign in again."));
        limiter.check(FAILED, account.getEmail(), MAX_FAILED);
        boolean settingUp = !account.isTotpEnabled();
        boolean correct = totp.verify(account, request.code())
                || !settingUp && totp.useRecoveryCode(account.getId(), request.code());
        if (!correct || oneTimeTokens.useLink(OneTimeTokens.Purpose.SECOND_FACTOR, request.challenge()).isEmpty()) {
            limiter.add(FAILED, account.getEmail(), LOCKOUT);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "This code is wrong.");
        }
        limiter.clear(FAILED, account.getEmail());
        return signedIn(account, App.ADMIN, client, settingUp ? totp.finishSetup(account.getId()) : null);
    }

    /** For someone who is signed in already: refunds, role changes and exports ask for a new code. Returns a new access token. */
    String confirm(Long userId, String sessionId, String code) {
        UserAccount account = accounts.findById(userId).filter(UserAccount::isActive)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Please sign in again."));
        limiter.check(FAILED, account.getEmail(), MAX_FAILED);
        if (!account.isTotpEnabled() || !totp.verify(account, code) && !totp.useRecoveryCode(userId, code)) {
            limiter.add(FAILED, account.getEmail(), LOCKOUT);
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "This code is wrong or was already used.");
        }
        limiter.clear(FAILED, account.getEmail());
        return sessions.confirm(account, App.ADMIN, sessionId);
    }

    private Result signedIn(UserAccount account, App app, Sessions.Client client, List<String> recoveryCodes) {
        Sessions.Tokens tokens = sessions.start(account, app, client);
        return new Result(new SigninView(null, null, null, null, recoveryCodes, accountService.view(account, app)), tokens);
    }
}
