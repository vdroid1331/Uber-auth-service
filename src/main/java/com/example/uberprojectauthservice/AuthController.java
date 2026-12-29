package com.example.uberprojectauthservice;

import com.example.contracts.App;
import com.example.contracts.Flag;
import com.example.websupport.Flags;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.WebUtils;

import java.time.Duration;
import java.util.List;

/** Tokens travel only in HttpOnly cookies, never in a response body. */
@RestController
@RequestMapping("/api/v1/auth")
class AuthController {

    private final AccountService accounts;
    private final SigninService signin;
    private final Sessions sessions;
    private final RateLimiter limiter;
    private final AuthProperties properties;
    private final Flags flags;

    AuthController(AccountService accounts, SigninService signin, Sessions sessions, RateLimiter limiter, AuthProperties properties, Flags flags) {
        this.accounts = accounts;
        this.signin = signin;
        this.sessions = sessions;
        this.limiter = limiter;
        this.properties = properties;
        this.flags = flags;
    }

    @PostMapping("/signup/rider")
    @ResponseStatus(HttpStatus.CREATED)
    AccountService.AccountView signUpRider(@Valid @RequestBody Requests.Signup request, HttpServletRequest http) {
        return signUp(App.RIDER, request, http);
    }

    @PostMapping("/signup/driver")
    @ResponseStatus(HttpStatus.CREATED)
    AccountService.AccountView signUpDriver(@Valid @RequestBody Requests.Signup request, HttpServletRequest http) {
        if (!flags.isOn(Flag.DRIVER_SIGNUP)) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "We are not taking new drivers at the moment.");
        }
        return signUp(App.DRIVER, request, http);
    }

    private AccountService.AccountView signUp(App app, Requests.Signup request, HttpServletRequest http) {
        limiter.count("signup-ip", client(http).ip(), properties.signupsPerHour(), Duration.ofHours(1));
        return accounts.signUp(app, request);
    }

    @PostMapping("/signin")
    ResponseEntity<SigninService.SigninView> signIn(@RequestHeader(App.HEADER) App app, @Valid @RequestBody Requests.Signin request, HttpServletRequest http) {
        return answer(signin.signIn(app, request, client(http)));
    }

    @PostMapping("/signin/totp")
    ResponseEntity<SigninService.SigninView> secondStep(@Valid @RequestBody Requests.SecondStep request, HttpServletRequest http) {
        return answer(signin.secondStep(request, client(http)));
    }

    /** Staff only. Refunds, role changes and exports work for ten minutes after this. */
    @PostMapping("/confirm")
    ResponseEntity<Void> confirm(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody Requests.Confirm request) {
        String access = signin.confirm(userId(jwt), jwt.getClaimAsString("sid"), request.code());
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, cookie(App.ADMIN.accessCookie(), access, App.ADMIN.path(), properties.accessTokenLife())).build();
    }

    @PostMapping("/refresh")
    ResponseEntity<Void> refresh(@RequestHeader(App.HEADER) App app, HttpServletRequest http) {
        Cookie cookie = WebUtils.getCookie(http, app.refreshCookie());
        if (cookie == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Please sign in again.");
        }
        return ResponseEntity.noContent().headers(cookies(sessions.refresh(app, cookie.getValue()))).build();
    }

    @PostMapping("/signout")
    ResponseEntity<Void> signOut(@RequestHeader(App.HEADER) App app, HttpServletRequest http) {
        Cookie cookie = WebUtils.getCookie(http, app.refreshCookie());
        if (cookie != null) {
            sessions.end(cookie.getValue());
        }
        return ResponseEntity.noContent().headers(clearedCookies(app)).build();
    }

    @GetMapping("/me")
    AccountService.AccountView me(@AuthenticationPrincipal Jwt jwt) {
        return accounts.me(userId(jwt), jwt.getClaimAsStringList("roles"), jwt.getClaimAsStringList("permissions"));
    }

    /** For emails and text messages. The apps remember their own language, also before someone signs in. */
    @PutMapping("/language")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void setLanguage(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody Requests.Language request) {
        accounts.setLanguage(userId(jwt), request.language());
    }

    @GetMapping("/sessions")
    List<Sessions.SessionView> sessions(@AuthenticationPrincipal Jwt jwt) {
        return sessions.list(userId(jwt), jwt.getClaimAsString("sid"));
    }

    @DeleteMapping("/sessions/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void endSession(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
        if (!sessions.end(userId(jwt), id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    /** Signs out everywhere, including here. */
    @DeleteMapping("/sessions")
    ResponseEntity<Void> endAllSessions(@RequestHeader(App.HEADER) App app, @AuthenticationPrincipal Jwt jwt) {
        sessions.endAll(userId(jwt));
        return ResponseEntity.noContent().headers(clearedCookies(app)).build();
    }

    @PostMapping("/email/link")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void sendEmailLink(@RequestHeader(App.HEADER) App app, @AuthenticationPrincipal Jwt jwt) {
        limiter.count("email-link", jwt.getSubject(), 3, Duration.ofMinutes(15));
        accounts.sendEmailLink(userId(jwt), app);
    }

    @PostMapping("/email/verify")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void verifyEmail(@Valid @RequestBody Requests.Token request) {
        accounts.verifyEmail(request.token());
    }

    @PostMapping("/phone/code")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void sendPhoneCode(@AuthenticationPrincipal Jwt jwt) {
        limiter.count("phone-code", jwt.getSubject(), 3, Duration.ofMinutes(15));
        accounts.sendPhoneCode(userId(jwt));
    }

    @PostMapping("/phone/verify")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void verifyPhone(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody Requests.Code request) {
        accounts.verifyPhone(userId(jwt), request.code());
    }

    @PostMapping("/password/forgot")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void forgotPassword(@RequestHeader(App.HEADER) App app, @Valid @RequestBody Requests.ForgotPassword request, HttpServletRequest http) {
        limiter.count("forgot-ip", client(http).ip(), 20, Duration.ofHours(1));
        limiter.count("forgot-email", AccountService.normalise(request.email()), 3, Duration.ofHours(1));
        accounts.forgotPassword(app, request.email());
    }

    @PostMapping("/password/reset")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void resetPassword(@Valid @RequestBody Requests.ResetPassword request) {
        accounts.resetPassword(request.token(), request.password());
    }

    /** Signs out everywhere, so the user signs in again with the new password. */
    @PutMapping("/password")
    ResponseEntity<Void> changePassword(@RequestHeader(App.HEADER) App app, @AuthenticationPrincipal Jwt jwt, @Valid @RequestBody Requests.ChangePassword request) {
        limiter.count("change-password", jwt.getSubject(), 5, Duration.ofMinutes(15));
        accounts.changePassword(userId(jwt), request.currentPassword(), request.newPassword());
        return ResponseEntity.noContent().headers(clearedCookies(app)).build();
    }

    private static Long userId(Jwt jwt) {
        return Long.valueOf(jwt.getSubject());
    }

    private static Sessions.Client client(HttpServletRequest http) {
        String ip = http.getHeader(App.CLIENT_IP_HEADER);
        return new Sessions.Client(ip == null ? http.getRemoteAddr() : ip, http.getHeader(HttpHeaders.USER_AGENT));
    }

    private ResponseEntity<SigninService.SigninView> answer(SigninService.Result result) {
        return ResponseEntity.ok().headers(result.tokens() == null ? new HttpHeaders() : cookies(result.tokens())).body(result.view());
    }

    private HttpHeaders cookies(Sessions.Tokens tokens) {
        return cookies(tokens.app(), tokens.access(), properties.accessTokenLife(), tokens.refresh(), tokens.life());
    }

    private HttpHeaders clearedCookies(App app) {
        return cookies(app, "", Duration.ZERO, "", Duration.ZERO);
    }

    private HttpHeaders cookies(App app, String access, Duration accessLife, String refresh, Duration refreshLife) {
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.SET_COOKIE, cookie(app.accessCookie(), access, app.path(), accessLife));
        headers.add(HttpHeaders.SET_COOKIE, cookie(app.refreshCookie(), refresh, app.path() + "/api/v1/auth", refreshLife));
        return headers;
    }

    private String cookie(String name, String value, String path, Duration life) {
        return ResponseCookie.from(name, value).httpOnly(true).secure(properties.cookieSecure()).sameSite("Lax").path(path).maxAge(life).build().toString();
    }
}
