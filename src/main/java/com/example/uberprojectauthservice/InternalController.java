package com.example.uberprojectauthservice;

import com.example.contracts.ServiceToken;
import io.swagger.v3.oas.annotations.Hidden;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;

/** For other services. The gateway does not route here. */
@Hidden
@RestController
class InternalController {

    private final SigningKeys keys;
    private final AccessTokens tokens;
    private final byte[] secret;

    InternalController(SigningKeys keys, AccessTokens tokens, @Value("${SERVICE_SECRET}") String secret) {
        this.keys = keys;
        this.tokens = tokens;
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
    }

    @GetMapping("/.well-known/jwks.json")
    Map<String, Object> publicKeys() {
        return keys.publicKeys().toJSONObject();
    }

    @PostMapping("/internal/token")
    ServiceToken serviceToken(@RequestHeader(name = HttpHeaders.AUTHORIZATION, defaultValue = "") String authorization) {
        if (authorization.startsWith("Basic ")) {
            try {
                String[] parts = new String(Base64.getDecoder().decode(authorization.substring(6)), StandardCharsets.UTF_8).split(":", 2);
                if (parts.length == 2 && MessageDigest.isEqual(secret, parts[1].getBytes(StandardCharsets.UTF_8))) {
                    return tokens.forService(parts[0]);
                }
            } catch (IllegalArgumentException ex) {
                // not base64: refused below
            }
        }
        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    }
}
