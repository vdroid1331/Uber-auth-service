package com.example.uberprojectauthservice;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.Optional;

/** Links and codes that work once, expire, and are stored hashed. A new one replaces the last for the same purpose. */
@Component
class OneTimeTokens {

    enum Purpose {
        VERIFY_EMAIL,
        RESET_PASSWORD,
        VERIFY_PHONE,
        SECOND_FACTOR
    }

    private static final int MAX_ATTEMPTS = 5;

    private final JdbcClient db;

    OneTimeTokens(JdbcClient db) {
        this.db = db;
    }

    @Transactional
    public String createLink(Long userId, Purpose purpose, Duration life) {
        String token = Secrets.token();
        save(userId, purpose, Secrets.sha256(token), life);
        return token;
    }

    @Transactional
    public String createCode(Long userId, Purpose purpose, Duration life) {
        String code = Secrets.sixDigits();
        save(userId, purpose, codeHash(userId, code), life);
        return code;
    }

    /** Returns the user and uses up the token. */
    @Transactional
    public Optional<Long> useLink(Purpose purpose, String token) {
        Optional<Long> user = peek(purpose, token);
        return user.filter(id -> db.sql("update one_time_token set used_at = utc_timestamp(6) where token_hash = ? and purpose = ? and used_at is null")
                .params(Secrets.sha256(token), purpose.name()).update() == 1);
    }

    /** Returns the user without using up the token, and counts the attempt. */
    @Transactional
    public Optional<Long> peek(Purpose purpose, String token) {
        String hash = Secrets.sha256(token);
        int found = db.sql("""
                update one_time_token set attempts = attempts + 1
                where token_hash = ? and purpose = ? and used_at is null and expires_at > utc_timestamp(6) and attempts < ?""")
                .params(hash, purpose.name(), MAX_ATTEMPTS).update();
        return found == 0 ? Optional.empty() : db.sql("select user_id from one_time_token where token_hash = ? and purpose = ?")
                .params(hash, purpose.name()).query(Long.class).optional();
    }

    @Transactional
    public boolean useCode(Long userId, Purpose purpose, String code) {
        // Count first, so parallel guesses cannot exceed the limit
        int open = db.sql("""
                update one_time_token set attempts = attempts + 1
                where user_id = ? and purpose = ? and used_at is null and expires_at > utc_timestamp(6) and attempts < ?""")
                .params(userId, purpose.name(), MAX_ATTEMPTS).update();
        return open == 1 && db.sql("update one_time_token set used_at = utc_timestamp(6) where user_id = ? and purpose = ? and token_hash = ? and used_at is null")
                .params(userId, purpose.name(), codeHash(userId, code)).update() == 1;
    }

    private void save(Long userId, Purpose purpose, String hash, Duration life) {
        db.sql("delete from one_time_token where user_id = ? and purpose = ?").params(userId, purpose.name()).update();
        db.sql("""
                insert into one_time_token (user_id, purpose, token_hash, expires_at)
                values (?, ?, ?, utc_timestamp(6) + interval ? second)""")
                .params(userId, purpose.name(), hash, life.toSeconds()).update();
    }

    private static String codeHash(Long userId, String code) {
        return Secrets.sha256(userId + ":" + code);
    }
}
