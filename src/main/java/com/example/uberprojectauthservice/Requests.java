package com.example.uberprojectauthservice;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.util.Set;

/** What callers send. BCrypt accepts at most 72 bytes of password. */
final class Requests {

    private Requests() {
    }

    record Signup(@NotBlank @Email @Size(max = 255) String email,
                  @NotBlank @Size(min = 10, max = 72) String password,
                  @NotBlank @Size(max = 100) String name,
                  @NotBlank @Pattern(regexp = "\\+[1-9][0-9]{7,14}", message = "must look like +919876543210") String phoneNumber) {
    }

    record Signin(@NotBlank String email, @NotBlank @Size(max = 72) String password) {
    }

    /** {@code code} is from the authenticator app, or a recovery code. */
    record SecondStep(@NotBlank String challenge, @NotBlank @Size(max = 32) String code) {
    }

    record Token(@NotBlank String token) {
    }

    record ForgotPassword(@NotBlank @Email String email) {
    }

    record ResetPassword(@NotBlank String token, @NotBlank @Size(min = 10, max = 72) String password) {
    }

    record ChangePassword(@NotBlank @Size(max = 72) String currentPassword, @NotBlank @Size(min = 10, max = 72) String newPassword) {
    }

    record Language(@NotNull @Pattern(regexp = "en|hi|ar") String language) {
    }

    record Code(@NotBlank @Pattern(regexp = "[0-9]{6}") String code) {
    }

    /** From the authenticator app, or a recovery code. */
    record Confirm(@NotBlank @Size(max = 32) String code) {
    }

    record Invite(@NotBlank @Email @Size(max = 255) String email, @NotEmpty Set<@NotBlank String> roles) {
    }

    record Roles(@NotNull Set<@NotBlank String> roles) {
    }

    record Permissions(@NotNull Set<@NotBlank String> permissions) {
    }

    record Suspension(@NotNull Boolean suspended, @NotBlank @Size(max = 500) String reason) {
    }
}
