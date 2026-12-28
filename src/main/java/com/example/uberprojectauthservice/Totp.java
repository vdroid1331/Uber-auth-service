package com.example.uberprojectauthservice;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.encrypt.TextEncryptor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;

/** Codes from an authenticator app (RFC 6238: SHA-1, 6 digits, 30 seconds). */
@Component
class Totp {

    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private final JdbcClient db;
    private final TextEncryptor encryptor;

    Totp(JdbcClient db, TextEncryptor encryptor) {
        this.db = db;
        this.encryptor = encryptor;
    }

    /** Creates a new secret. It only counts once a code from it has been confirmed. */
    @Transactional
    public String startSetup(Long userId) {
        String secret = base32(Secrets.bytes(20));
        db.sql("update user_account set totp_secret = ?, totp_last_step = 0 where id = ? and totp_enabled = 0")
                .params(encryptor.encrypt(secret), userId).update();
        return secret;
    }

    static String uri(String email, String secret) {
        String label = URLEncoder.encode("Ride Admin:" + email, StandardCharsets.UTF_8).replace("+", "%20");
        return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=Ride%20Admin";
    }

    /** Allows one step of clock difference. Each code works once. */
    @Transactional
    public boolean verify(UserAccount account, String code) {
        if (account.getTotpSecret() == null) {
            return false;
        }
        byte[] secret = fromBase32(encryptor.decrypt(account.getTotpSecret()));
        long now = Instant.now().getEpochSecond() / 30;
        for (long step = now - 1; step <= now + 1; step++) {
            if (MessageDigest.isEqual(code(secret, step).getBytes(StandardCharsets.UTF_8), code.getBytes(StandardCharsets.UTF_8))) {
                return db.sql("update user_account set totp_last_step = ? where id = ? and totp_last_step < ?")
                        .params(step, account.getId(), step).update() == 1;
            }
        }
        return false;
    }

    /** Turns two-factor on and returns recovery codes. They are shown once and stored hashed. */
    @Transactional
    public List<String> finishSetup(Long userId) {
        db.sql("update user_account set totp_enabled = 1 where id = ?").param(userId).update();
        db.sql("delete from recovery_code where user_id = ?").param(userId).update();
        List<String> codes = Stream.generate(() -> base32(Secrets.bytes(10)).toLowerCase()).limit(10).toList();
        codes.forEach(code -> db.sql("insert into recovery_code (user_id, code_hash) values (?, ?)").params(userId, Secrets.sha256(code)).update());
        return codes;
    }

    @Transactional
    public boolean useRecoveryCode(Long userId, String code) {
        return db.sql("update recovery_code set used_at = utc_timestamp(6) where user_id = ? and code_hash = ? and used_at is null")
                .params(userId, Secrets.sha256(code.trim().toLowerCase())).update() == 1;
    }

    static String code(byte[] secret, long step) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secret, "HmacSHA1"));
            byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int number = ByteBuffer.wrap(hash).getInt(hash[hash.length - 1] & 0xf) & 0x7fffffff;
            return "%06d".formatted(number % 1_000_000);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException(ex);
        }
    }

    static String base32(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        int buffer = 0;
        int bits = 0;
        for (byte b : bytes) {
            buffer = (buffer << 8 | b & 0xff) & 0xffff;
            for (bits += 8; bits >= 5; bits -= 5) {
                out.append(ALPHABET.charAt(buffer >> bits - 5 & 31));
            }
        }
        return out.toString();
    }

    static byte[] fromBase32(String text) {
        ByteBuffer out = ByteBuffer.allocate(text.length() * 5 / 8);
        int buffer = 0;
        int bits = 0;
        for (char c : text.toCharArray()) {
            buffer = (buffer << 5 | ALPHABET.indexOf(c)) & 0xffff;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.put((byte) (buffer >> bits));
            }
        }
        return out.array();
    }
}
