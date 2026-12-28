package com.example.uberprojectauthservice;

import jakarta.validation.constraints.NotBlank;

public record SigninRequest(@NotBlank String email, @NotBlank String password) {
}
