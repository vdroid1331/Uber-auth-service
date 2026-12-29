package com.example.uberprojectauthservice;

import com.example.contracts.App;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

/** One session per sign-in. Its refresh token is replaced on every use. */
@Component
class Sessions {

    record Client(String ip, String userAgent) {
    }

    record Tokens(UserAccount account, App app, String access, String refresh, Duration life) {
    }

    record SessionView(String id, App app, String userAgent, String ip, Instant createdAt, Instant lastUsedAt, boolean current) {
    }

    private record Found(String sessionId, long userId, String app, boolean open, boolean used, boolean justUsed, long secondsLeft) {
    }

    private final JdbcClient db;
    private final UserAccountRepository accounts;
    private final AccessTokens accessTokens;
    private final AuthProperties properties;

    Sessions(JdbcClient db, UserAccountRepository accounts, AccessTokens accessTokens, AuthProperties properties) {
        this.db = db;
        this.accounts = accounts;
        this.accessTokens = accessTokens;
        this.properties = properties;
    }

    @Transactional
    public Tokens start(UserAccount account, App app, Client client) {
        Duration life = app == App.ADMIN ? properties.adminSessionLife() : properties.sessionLife();
        String id = UUID.randomUUID().toString();
        String agent = client.userAgent();
        db.sql("""
                insert into user_session (id, user_id, app, user_agent, ip, created_at, last_used_at, expires_at, second_factor_at)
                values (?, ?, ?, ?, ?, utc_timestamp(6), utc_timestamp(6), utc_timestamp(6) + interval ? second, if(app = 'ADMIN', utc_timestamp(6), null))""")
                .params(id, account.getId(), app.name(), agent != null && agent.length() > 255 ? agent.substring(0, 255) : agent,
                        client.ip(), life.toSeconds()).update();
        return issue(account, app, id, life);
    }

    /** Swaps a refresh token for new tokens. An old one that turns up again was copied, so its session ends. */
    @Transactional(noRollbackFor = ResponseStatusException.class)
    public Tokens refresh(App app, String refreshToken) {
        String hash = Secrets.sha256(refreshToken);
        Found found = db.sql("""
                select s.id as session_id, s.user_id, s.app,
                       (s.revoked_at is null and s.expires_at > utc_timestamp(6)) as open,
                       (t.used_at is not null) as used,
                       coalesce(t.used_at > utc_timestamp(6) - interval 10 second, false) as just_used,
                       timestampdiff(second, utc_timestamp(6), s.expires_at) as seconds_left
                from refresh_token t join user_session s on s.id = t.session_id
                where t.token_hash = ? for update""").param(hash).query(Found.class).optional().orElseThrow(Sessions::signInAgain);
        if (!found.open() || !found.app().equals(app.name())) {
            throw signInAgain();
        }
        if (found.justUsed()) {
            // Two tabs refreshed at once. The other one already has the new cookies.
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Already refreshed. Please try again.");
        }
        UserAccount account = accounts.findById(found.userId()).filter(UserAccount::isActive).orElse(null);
        if (found.used() || account == null || account.rolesFor(app).isEmpty()) {
            db.sql("update user_session set revoked_at = utc_timestamp(6) where id = ?").param(found.sessionId()).update();
            throw signInAgain();
        }
        db.sql("update refresh_token set used_at = utc_timestamp(6) where token_hash = ?").param(hash).update();
        // Admin sessions keep their original end; the others continue while they are used
        Duration life = app == App.ADMIN ? Duration.ofSeconds(found.secondsLeft()) : properties.sessionLife();
        db.sql("update user_session set last_used_at = utc_timestamp(6), expires_at = utc_timestamp(6) + interval ? second where id = ?")
                .params(life.toSeconds(), found.sessionId()).update();
        return issue(account, app, found.sessionId(), life);
    }

    @Transactional
    public void end(String refreshToken) {
        db.sql("""
                update user_session set revoked_at = utc_timestamp(6)
                where revoked_at is null and id = (select session_id from refresh_token where token_hash = ?)""")
                .param(Secrets.sha256(refreshToken)).update();
    }

    @Transactional
    public boolean end(Long userId, String sessionId) {
        return db.sql("update user_session set revoked_at = utc_timestamp(6) where id = ? and user_id = ? and revoked_at is null")
                .params(sessionId, userId).update() == 1;
    }

    @Transactional
    public void endAll(Long userId) {
        db.sql("update user_session set revoked_at = utc_timestamp(6) where user_id = ? and revoked_at is null").param(userId).update();
    }

    @Transactional(readOnly = true)
    public List<SessionView> list(Long userId, String currentId) {
        return db.sql("select * from user_session where user_id = ? and revoked_at is null and expires_at > utc_timestamp(6) order by last_used_at desc")
                .param(userId).query((rs, i) -> new SessionView(rs.getString("id"), App.valueOf(rs.getString("app")), rs.getString("user_agent"),
                        rs.getString("ip"), rs.getObject("created_at", LocalDateTime.class).toInstant(ZoneOffset.UTC),
                        rs.getObject("last_used_at", LocalDateTime.class).toInstant(ZoneOffset.UTC), rs.getString("id").equals(currentId))).list();
    }

    /** Remembers that a code was just entered. The new access token says so; the refresh token stays as it is. */
    @Transactional
    public String confirm(UserAccount account, App app, String sessionId) {
        int open = db.sql("""
                update user_session set second_factor_at = utc_timestamp(6)
                where id = ? and user_id = ? and app = ? and revoked_at is null and expires_at > utc_timestamp(6)""")
                .params(sessionId, account.getId(), app.name()).update();
        if (open == 0) {
            throw signInAgain();
        }
        return accessTokens.forUser(account, app, sessionId, secondFactorAt(sessionId));
    }

    private Long secondFactorAt(String sessionId) {
        return db.sql("select timestampdiff(second, '1970-01-01', second_factor_at) from user_session where id = ?").param(sessionId).query(Long.class).optional().orElse(null);
    }

    private Tokens issue(UserAccount account, App app, String sessionId, Duration life) {
        String refresh = Secrets.token();
        db.sql("insert into refresh_token (token_hash, session_id, created_at) values (?, ?, utc_timestamp(6))")
                .params(Secrets.sha256(refresh), sessionId).update();
        return new Tokens(account, app, accessTokens.forUser(account, app, sessionId, secondFactorAt(sessionId)), refresh, life);
    }

    private static ResponseStatusException signInAgain() {
        return new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Please sign in again.");
    }
}
