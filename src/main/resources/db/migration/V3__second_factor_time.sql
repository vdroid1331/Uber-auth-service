-- When the person behind the session last entered a code from their authenticator app
ALTER TABLE user_session
    ADD second_factor_at DATETIME(6) NULL;
