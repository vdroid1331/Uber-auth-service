package com.example.uberprojectauthservice;

import com.example.websupport.PublicPaths;
import com.example.websupport.ResourceServerAutoConfiguration;
import com.example.websupport.ServiceTokenSource;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.encrypt.Encryptors;
import org.springframework.security.crypto.encrypt.TextEncryptor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

@Configuration
class SecurityBeans {

    @Bean
    PublicPaths publicPaths() {
        return new PublicPaths("/api/v1/auth/signup/*", "/api/v1/auth/signin", "/api/v1/auth/signin/totp",
                "/api/v1/auth/refresh", "/api/v1/auth/signout", "/api/v1/auth/email/verify",
                "/api/v1/auth/password/forgot", "/api/v1/auth/password/reset",
                "/.well-known/jwks.json", "/internal/token"); // the last one checks the service secret itself
    }

    @Bean
    JwtDecoder jwtDecoder(SigningKeys keys) {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, new ImmutableJWKSet<>(keys.publicKeys())));
        processor.setJWTClaimsSetVerifier((claims, context) -> { }); // the validator below checks them
        NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(ResourceServerAutoConfiguration.ISSUER));
        return decoder;
    }

    @Bean
    ServiceTokenSource serviceTokenSource(AccessTokens tokens) {
        return () -> tokens.forService("UberAuthService").token();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    TextEncryptor textEncryptor(AuthProperties properties) {
        // The salt only has to be fixed: the key itself is random
        return Encryptors.delux(properties.dataKey(), "5c0744940b5c369b");
    }
}
