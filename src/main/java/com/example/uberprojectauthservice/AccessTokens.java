package com.example.uberprojectauthservice;

import com.example.contracts.App;
import com.example.contracts.ServiceToken;
import com.example.websupport.ResourceServerAutoConfiguration;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

@Component
class AccessTokens {

    private static final Duration SERVICE_TOKEN_LIFE = Duration.ofMinutes(5);

    private final JwtEncoder encoder;
    private final JwsHeader header;
    private final JdbcClient db;
    private final Duration life;

    AccessTokens(SigningKeys keys, JdbcClient db, AuthProperties properties) {
        this.encoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(keys.current())));
        this.header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(keys.current().getKeyID()).build();
        this.db = db;
        this.life = properties.accessTokenLife();
    }

    String forUser(UserAccount account, App app, String sessionId, Long secondFactorAt) {
        List<String> roles = account.rolesFor(app);
        return sign(account.getId().toString(), roles, permissions(roles), sessionId, secondFactorAt, Instant.now().plus(life));
    }

    ServiceToken forService(String name) {
        Instant expiresAt = Instant.now().plus(SERVICE_TOKEN_LIFE);
        return new ServiceToken(sign("service:" + name, List.of("SERVICE"), List.of(), null, null, expiresAt), expiresAt);
    }

    List<String> permissions(List<String> roles) {
        return roles.isEmpty() ? List.of() : db.sql("select distinct permission from role_permission where role in (:roles) order by permission")
                .param("roles", roles).query(String.class).list();
    }

    private String sign(String subject, List<String> roles, List<String> permissions, String sessionId, Long secondFactorAt, Instant expiresAt) {
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder().issuer(ResourceServerAutoConfiguration.ISSUER).subject(subject)
                .issuedAt(Instant.now()).expiresAt(expiresAt).claim("roles", roles).claim("permissions", permissions);
        if (sessionId != null) {
            claims.claim("sid", sessionId);
        }
        if (secondFactorAt != null) {
            claims.claim(ResourceServerAutoConfiguration.SECOND_FACTOR_AT, secondFactorAt);
        }
        return encoder.encode(JwtEncoderParameters.from(header, claims.build())).getTokenValue();
    }
}
