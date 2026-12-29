package com.example.uberprojectauthservice;

import com.example.contracts.App;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.MessageSource;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

import java.text.MessageFormat;
import java.util.Locale;

/** Sends in the background, so response times do not reveal whether an account exists. */
@Component
class Messages {

    private static final Logger log = LoggerFactory.getLogger(Messages.class);

    private final JavaMailSender mail;
    private final AuthProperties properties;
    private final MessageSource texts;

    Messages(JavaMailSender mail, AuthProperties properties, MessageSource texts) {
        this.mail = mail;
        this.properties = properties;
        this.texts = texts;
    }

    @Async
    public void verifyEmail(String email, String language, App app, String token) {
        send(email, language, "Confirm your email", text(language, "Open this link to confirm your email address. It works for 24 hours.") + "\n\n" + link(app, "verify-email", token));
    }

    @Async
    public void resetPassword(String email, String language, App app, String token) {
        send(email, language, "Reset your password", text(language, "Open this link to choose a new password. It works for 30 minutes.") + "\n\n"
                + link(app, "reset-password", token) + "\n\n" + text(language, "If you did not ask for this, ignore this email."));
    }

    @Async
    public void invite(String email, String token) {
        send(email, Languages.ENGLISH, "You are invited to the admin panel", "Open this link to choose a password. It works for three days. You also need an authenticator app on your phone.\n\n"
                + link(App.ADMIN, "reset-password", token));
    }

    /** Text messages cost money, so in development they arrive in the test mailbox instead. */
    @Async
    public void phoneCode(String phoneNumber, String language, String code) {
        send(phoneNumber.replaceAll("[^0-9]", "") + "@sms.local", language, "Your code",
                text(language, "Your code is {0}. It works for 10 minutes.", code));
    }

    private String link(App app, String page, String token) {
        // After the # so that it never reaches server logs
        return properties.appUrls().get(app.id()) + "/" + page + "#token=" + token;
    }

    private String text(String language, String english, Object... values) {
        String found = texts.getMessage(english, values, null, Locale.of(language));
        return found == null ? new MessageFormat(english, Locale.ENGLISH).format(values) : found;
    }

    private void send(String to, String language, String subject, String text) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(properties.mailFrom());
        message.setTo(to);
        message.setSubject(text(language, subject));
        message.setText(text);
        try {
            mail.send(message);
        } catch (MailException ex) {
            log.error("Could not send \"{}\"", subject, ex);
        }
    }
}
