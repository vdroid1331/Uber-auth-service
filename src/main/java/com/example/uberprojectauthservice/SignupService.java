package com.example.uberprojectauthservice;

import com.example.contracts.SaveRiderRequest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class SignupService {

    private final UserAccountRepository accounts;
    private final PasswordEncoder passwordEncoder;
    private final EntityClient entityClient;

    public SignupService(UserAccountRepository accounts, PasswordEncoder passwordEncoder, EntityClient entityClient) {
        this.accounts = accounts;
        this.passwordEncoder = passwordEncoder;
        this.entityClient = entityClient;
    }

    /** If the profile cannot be created, the account is rolled back. Plan task 1.2 replaces the call with an event. */
    @Transactional
    public SignupResponse signUpRider(SignupRequest request) {
        UserAccount account = new UserAccount();
        account.setEmail(request.email());
        account.setPasswordHash(passwordEncoder.encode(request.password()));
        try {
            accounts.saveAndFlush(account);
        } catch (DataIntegrityViolationException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "This email is already registered");
        }
        entityClient.saveRider(account.getId(), new SaveRiderRequest(request.name(), request.phoneNumber()));
        return new SignupResponse(account.getId(), account.getEmail(), request.name(), request.phoneNumber(),
                account.getCreatedAt());
    }
}
