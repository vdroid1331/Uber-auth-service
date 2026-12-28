package com.example.uberprojectauthservice;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.Map;

@ConfigurationProperties("auth")
public record AuthProperties(String signingKey, String previousKey, String dataKey, boolean cookieSecure, String mailFrom,
                             Duration accessTokenLife, Duration sessionLife, Duration adminSessionLife,
                             int signupsPerHour, FirstAdmin firstAdmin, Map<String, String> appUrls) {

    public record FirstAdmin(String email, String password) {
    }
}
