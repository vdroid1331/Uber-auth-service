package com.example.uberprojectauthservice;

import com.example.contracts.App;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/** Sends in the background, so response times do not reveal whether an account exists. */
@Component
class Messages {

    private static final Logger log = LoggerFactory.getLogger(Messages.class);

    private final JavaMailSender mail;
    private final AuthProperties properties;

    Messages(JavaMailSender mail, AuthProperties properties) {
        this.mail = mail;
        this.properties = properties;
    }

    @Async
    public void verifyEmail(String email, App app, String token) {
        send(email, "Confirm your email", "Open this link to confirm your email address. It works for 24 hours.\n\n" + link(app, "verify-email", token));
    }

    @Async
    public void resetPassword(String email, App app, String token) {
        send(email, "Reset your password", "Open this link to choose a new password. It works for 30 minutes.\n\n"
                + link(app, "reset-password", token) + "\n\nIf you did not ask for this, ignore this email.");
    }

    @Async
    public void invite(String email, String token) {
        send(email, "You are invited to the admin panel", "Open this link to choose a password. It works for three days. You also need an authenticator app on your phone.\n\n"
                + link(App.ADMIN, "reset-password", token));
    }

    /** Text messages cost money, so in development they arrive in the test mailbox instead. */
    @Async
    public void phoneCode(String phoneNumber, String code) {
        send(phoneNumber.replaceAll("[^0-9]", "") + "@sms.local", "Your code", "Your code is " + code + ". It works for 10 minutes.");
    }

    private String link(App app, String page, String token) {
        // After the # so that it never reaches server logs
        return properties.appUrls().get(app.id()) + "/" + page + "#token=" + token;
    }

    private void send(String to, String subject, String text) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(properties.mailFrom());
        message.setTo(to);
        message.setSubject(subject);
        message.setText(text);
        try {
            mail.send(message);
        } catch (MailException ex) {
            log.error("Could not send \"{}\"", subject, ex);
        }
    }
}
