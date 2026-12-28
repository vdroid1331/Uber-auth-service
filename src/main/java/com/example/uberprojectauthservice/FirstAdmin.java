package com.example.uberprojectauthservice;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/** Creates the first super admin from ADMIN_EMAIL and ADMIN_PASSWORD, if there is none yet. */
@Component
class FirstAdmin implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(FirstAdmin.class);

    private final JdbcClient db;
    private final UserAccountRepository accounts;
    private final PasswordEncoder passwordEncoder;
    private final AuthProperties.FirstAdmin settings;

    FirstAdmin(JdbcClient db, UserAccountRepository accounts, PasswordEncoder passwordEncoder, AuthProperties properties) {
        this.db = db;
        this.accounts = accounts;
        this.passwordEncoder = passwordEncoder;
        this.settings = properties.firstAdmin();
    }

    @Override
    public void run(ApplicationArguments args) {
        boolean exists = db.sql("select count(*) from user_role where role = 'SUPER_ADMIN'").query(Long.class).single() > 0;
        if (exists || !StringUtils.hasText(settings.email()) || !StringUtils.hasText(settings.password())) {
            return;
        }
        String email = AccountService.normalise(settings.email());
        if (accounts.findByEmail(email).isPresent()) {
            log.warn("The first super admin was not created: ADMIN_EMAIL already belongs to another account");
            return;
        }
        UserAccount admin = new UserAccount();
        admin.setEmail(email);
        admin.setPasswordHash(passwordEncoder.encode(settings.password()));
        admin.setEmailVerified(true);
        admin.getRoles().add("SUPER_ADMIN");
        accounts.save(admin);
        log.info("Created the first super admin");
    }
}
