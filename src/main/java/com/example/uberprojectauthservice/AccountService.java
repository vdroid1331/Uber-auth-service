package com.example.uberprojectauthservice;

import com.example.contracts.App;
import com.example.contracts.UserRegistered;
import com.example.kafkasupport.Outbox;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;

/** Signup, verification and passwords. */
@Service
public class AccountService {

    record AccountView(Long id, String email, String phoneNumber, boolean emailVerified, boolean phoneVerified,
                       List<String> roles, List<String> permissions, String language) {
    }

    private final UserAccountRepository accounts;
    private final PasswordEncoder passwordEncoder;
    private final OneTimeTokens oneTimeTokens;
    private final Sessions sessions;
    private final Messages messages;
    private final Outbox outbox;
    private final AccessTokens accessTokens;

    AccountService(UserAccountRepository accounts, PasswordEncoder passwordEncoder, OneTimeTokens oneTimeTokens, Sessions sessions,
                   Messages messages, Outbox outbox, AccessTokens accessTokens) {
        this.accounts = accounts;
        this.passwordEncoder = passwordEncoder;
        this.oneTimeTokens = oneTimeTokens;
        this.sessions = sessions;
        this.messages = messages;
        this.outbox = outbox;
        this.accessTokens = accessTokens;
    }

    static String normalise(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    @Transactional
    public AccountView signUp(App app, Requests.Signup request) {
        UserAccount account = new UserAccount();
        account.setEmail(normalise(request.email()));
        account.setPhoneNumber(request.phoneNumber());
        account.setPasswordHash(hash(request.password()));
        account.getRoles().add(app.name());
        account.setLanguage(Languages.of(LocaleContextHolder.getLocale()));
        try {
            accounts.saveAndFlush(account);
        } catch (DataIntegrityViolationException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "This email or phone number is already registered.");
        }
        outbox.add(UserRegistered.of(account.getId(), app, request.name(), request.phoneNumber()));
        messages.verifyEmail(account.getEmail(), account.getLanguage(), app, oneTimeTokens.createLink(account.getId(), OneTimeTokens.Purpose.VERIFY_EMAIL, Duration.ofHours(24)));
        return view(account, app);
    }

    @Transactional(readOnly = true)
    public AccountView me(Long userId, List<String> roles, List<String> permissions) {
        UserAccount a = get(userId);
        return new AccountView(a.getId(), a.getEmail(), a.getPhoneNumber(), a.isEmailVerified(), a.isPhoneVerified(), roles, permissions, a.getLanguage());
    }

    AccountView view(UserAccount a, App app) {
        List<String> roles = a.rolesFor(app);
        return new AccountView(a.getId(), a.getEmail(), a.getPhoneNumber(), a.isEmailVerified(), a.isPhoneVerified(), roles, accessTokens.permissions(roles), a.getLanguage());
    }

    @Transactional
    public void sendEmailLink(Long userId, App app) {
        UserAccount account = get(userId);
        if (!account.isEmailVerified()) {
            messages.verifyEmail(account.getEmail(), account.getLanguage(), app, oneTimeTokens.createLink(userId, OneTimeTokens.Purpose.VERIFY_EMAIL, Duration.ofHours(24)));
        }
    }

    @Transactional
    public void verifyEmail(String token) {
        get(oneTimeTokens.useLink(OneTimeTokens.Purpose.VERIFY_EMAIL, token).orElseThrow(AccountService::badLink)).setEmailVerified(true);
    }

    @Transactional
    public void sendPhoneCode(Long userId) {
        UserAccount account = get(userId);
        if (account.getPhoneNumber() == null) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "This account has no phone number.");
        }
        messages.phoneCode(account.getPhoneNumber(), account.getLanguage(), oneTimeTokens.createCode(userId, OneTimeTokens.Purpose.VERIFY_PHONE, Duration.ofMinutes(10)));
    }

    // A wrong guess has to stay counted, so the exception must not undo it
    @Transactional(noRollbackFor = ResponseStatusException.class)
    public void verifyPhone(Long userId, String code) {
        if (!oneTimeTokens.useCode(userId, OneTimeTokens.Purpose.VERIFY_PHONE, code)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "This code is wrong or has expired.");
        }
        get(userId).setPhoneVerified(true);
    }

    /** Does nothing for an unknown address, and does not say so. */
    @Transactional
    public void forgotPassword(App app, String email) {
        accounts.findByEmail(normalise(email)).filter(UserAccount::isActive).filter(account -> !account.rolesFor(app).isEmpty())
                .ifPresent(account -> messages.resetPassword(account.getEmail(), account.getLanguage(), app,
                        oneTimeTokens.createLink(account.getId(), OneTimeTokens.Purpose.RESET_PASSWORD, Duration.ofMinutes(30))));
    }

    @Transactional
    public void resetPassword(String token, String password) {
        UserAccount account = get(oneTimeTokens.useLink(OneTimeTokens.Purpose.RESET_PASSWORD, token).orElseThrow(AccountService::badLink));
        account.setPasswordHash(hash(password));
        account.setEmailVerified(true); // the link was opened from that mailbox
        sessions.endAll(account.getId());
    }

    @Transactional
    public void changePassword(Long userId, String current, String next) {
        UserAccount account = get(userId);
        if (!passwordEncoder.matches(current, account.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The current password is wrong.");
        }
        account.setPasswordHash(hash(next));
        sessions.endAll(userId);
    }

    @Transactional
    public void setLanguage(Long userId, String language) {
        get(userId).setLanguage(language);
    }

    private String hash(String password) {
        if (password.getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "This password is too long.");
        }
        return passwordEncoder.encode(password);
    }

    private UserAccount get(Long id) {
        return accounts.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
    }

    private static ResponseStatusException badLink() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, "This link has expired or was already used.");
    }
}
