package com.example.uberprojectauthservice;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** The current key signs. The previous one, if set, is still accepted until its last tokens expire. */
@Component
class SigningKeys {

    private final RSAKey current;
    private final JWKSet accepted;

    SigningKeys(AuthProperties properties) {
        current = read(properties.signingKey());
        List<JWK> keys = new ArrayList<>(List.of(current));
        if (StringUtils.hasText(properties.previousKey())) {
            keys.add(read(properties.previousKey()));
        }
        accepted = new JWKSet(keys);
    }

    RSAKey current() {
        return current;
    }

    /** Public parts only. */
    JWKSet publicKeys() {
        return accepted.toPublicJWKSet();
    }

    private static RSAKey read(String base64) {
        try {
            KeyFactory rsa = KeyFactory.getInstance("RSA");
            RSAPrivateCrtKey key = (RSAPrivateCrtKey) rsa.generatePrivate(new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(base64)));
            RSAPublicKey publicKey = (RSAPublicKey) rsa.generatePublic(new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent()));
            return new RSAKey.Builder(publicKey).privateKey(key).keyUse(KeyUse.SIGNATURE).keyIDFromThumbprint().build();
        } catch (GeneralSecurityException | JOSEException | IllegalArgumentException ex) {
            throw new IllegalStateException("JWT_PRIVATE_KEY is not a base64 PKCS#8 RSA key. Run scripts/doctor.sh", ex);
        }
    }
}
