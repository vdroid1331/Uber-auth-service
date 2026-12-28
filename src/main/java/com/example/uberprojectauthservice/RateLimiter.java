package com.example.uberprojectauthservice;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.util.List;

/** Counts actions in Redis, so the limits hold across several copies of this service. */
@Component
class RateLimiter {

    private static final RedisScript<Long> COUNT = RedisScript.of("""
            local n = redis.call('INCR', KEYS[1])
            if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
            return n""", Long.class);

    private final StringRedisTemplate redis;

    RateLimiter(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /** Counts this action and refuses it once there were more than {@code max} in the time window. */
    void count(String action, String who, int max, Duration window) {
        if (add(action, who, window) > max) {
            throw tooMany();
        }
    }

    long add(String action, String who, Duration window) {
        return redis.execute(COUNT, List.of(key(action, who)), String.valueOf(window.toMillis()));
    }

    /** Refuses without counting. */
    void check(String action, String who, int max) {
        String count = redis.opsForValue().get(key(action, who));
        if (count != null && Long.parseLong(count) >= max) {
            throw tooMany();
        }
    }

    void clear(String action, String who) {
        redis.delete(key(action, who));
    }

    private static String key(String action, String who) {
        return "limit:" + action + ":" + Secrets.sha256(who); // no email addresses in Redis
    }

    private static ResponseStatusException tooMany() {
        return new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Too many attempts. Please try again later.");
    }
}
