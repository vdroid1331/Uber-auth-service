package com.example.uberprojectauthservice;

import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final SignupService signupService;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final long cookieExpiry;

    public AuthController(SignupService signupService, AuthenticationManager authenticationManager, JwtService jwtService,
                          @Value("${cookie.expiry}") long cookieExpiry) {
        this.signupService = signupService;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.cookieExpiry = cookieExpiry;
    }

    @PostMapping("/signup/passenger")
    @ResponseStatus(HttpStatus.CREATED)
    public SignupResponse signUp(@Valid @RequestBody SignupRequest request) {
        return signupService.signUpRider(request);
    }

    @PostMapping("/signin/passenger")
    public ResponseEntity<Map<String, Boolean>> signIn(@Valid @RequestBody SigninRequest request) {
        try {
            authenticationManager.authenticate(
                    UsernamePasswordAuthenticationToken.unauthenticated(request.email(), request.password()));
        } catch (BadCredentialsException ex) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Wrong email or password");
        }
        ResponseCookie cookie = ResponseCookie.from(JwtAuthFilter.COOKIE, jwtService.createToken(request.email()))
                .httpOnly(true).sameSite("Lax").path("/").maxAge(cookieExpiry).build();
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie.toString()).body(Map.of("success", true));
    }

    /** Only reached with a valid token; otherwise the security filter answers 401. */
    @GetMapping("/validate")
    public String validate() {
        return "Success";
    }
}
