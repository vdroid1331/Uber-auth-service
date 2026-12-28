package com.example.uberprojectauthservice;

import java.time.Instant;

public record SignupResponse(Long id, String email, String name, String phoneNumber, Instant createdAt) {
}
