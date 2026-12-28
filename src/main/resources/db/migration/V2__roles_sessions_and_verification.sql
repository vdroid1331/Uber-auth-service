ALTER TABLE user_account
    ADD phone_number      VARCHAR(32)  NULL,
    ADD status            VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
    ADD email_verified    BIT(1)       NOT NULL DEFAULT 0,
    ADD phone_verified    BIT(1)       NOT NULL DEFAULT 0,
    ADD totp_secret       VARCHAR(255) NULL,
    ADD totp_enabled      BIT(1)       NOT NULL DEFAULT 0,
    ADD totp_last_step    BIGINT       NOT NULL DEFAULT 0,
    ADD CONSTRAINT uc_user_account_phone UNIQUE (phone_number);

CREATE TABLE role
(
    name VARCHAR(32) NOT NULL PRIMARY KEY
);

CREATE TABLE permission
(
    name VARCHAR(64) NOT NULL PRIMARY KEY
);

CREATE TABLE role_permission
(
    role       VARCHAR(32) NOT NULL,
    permission VARCHAR(64) NOT NULL,
    PRIMARY KEY (role, permission),
    CONSTRAINT fk_role_permission_role FOREIGN KEY (role) REFERENCES role (name),
    CONSTRAINT fk_role_permission_permission FOREIGN KEY (permission) REFERENCES permission (name)
);

CREATE TABLE user_role
(
    user_id BIGINT      NOT NULL,
    role    VARCHAR(32) NOT NULL,
    PRIMARY KEY (user_id, role),
    CONSTRAINT fk_user_role_user FOREIGN KEY (user_id) REFERENCES user_account (id),
    CONSTRAINT fk_user_role_role FOREIGN KEY (role) REFERENCES role (name)
);

INSERT INTO role (name) VALUES ('RIDER'), ('DRIVER'), ('SUPPORT_AGENT'), ('OPS_MANAGER'), ('FINANCE'), ('SUPER_ADMIN');
INSERT INTO permission (name) VALUES ('audit:view'), ('dashboard:view'), ('driver:approve'), ('driver:view'), ('payment:view'), ('pricing:manage'), ('refund:approve'), ('review:moderate'), ('ride:manage'), ('ride:view'), ('rider:manage'), ('rider:view'), ('staff:manage'), ('support:handle'), ('system:manage');
INSERT INTO role_permission (role, permission) SELECT 'SUPER_ADMIN', name FROM permission;
INSERT INTO role_permission (role, permission) VALUES ('SUPPORT_AGENT', 'ride:view'), ('SUPPORT_AGENT', 'rider:view'), ('SUPPORT_AGENT', 'support:handle');
INSERT INTO role_permission (role, permission) VALUES ('OPS_MANAGER', 'ride:view'), ('OPS_MANAGER', 'rider:view'), ('OPS_MANAGER', 'support:handle'), ('OPS_MANAGER', 'ride:manage'), ('OPS_MANAGER', 'rider:manage'), ('OPS_MANAGER', 'driver:view'), ('OPS_MANAGER', 'driver:approve'), ('OPS_MANAGER', 'review:moderate');
INSERT INTO role_permission (role, permission) VALUES ('FINANCE', 'dashboard:view'), ('FINANCE', 'ride:view'), ('FINANCE', 'pricing:manage'), ('FINANCE', 'payment:view'), ('FINANCE', 'refund:approve');
-- Every account so far belongs to a rider
INSERT INTO user_role (user_id, role) SELECT id, 'RIDER' FROM user_account;

CREATE TABLE user_session
(
    id           CHAR(36)     NOT NULL PRIMARY KEY,
    user_id      BIGINT       NOT NULL,
    app          VARCHAR(16)  NOT NULL,
    user_agent   VARCHAR(255) NULL,
    ip           VARCHAR(64)  NULL,
    created_at   DATETIME(6)  NOT NULL,
    last_used_at DATETIME(6)  NOT NULL,
    expires_at   DATETIME(6)  NOT NULL,
    revoked_at   DATETIME(6)  NULL,
    INDEX idx_user_session_user (user_id),
    CONSTRAINT fk_user_session_user FOREIGN KEY (user_id) REFERENCES user_account (id)
);

-- Used tokens are kept, so that a stolen copy is recognised when it is used again.
CREATE TABLE refresh_token
(
    token_hash CHAR(64)    NOT NULL PRIMARY KEY,
    session_id CHAR(36)    NOT NULL,
    created_at DATETIME(6) NOT NULL,
    used_at    DATETIME(6) NULL,
    CONSTRAINT fk_refresh_token_session FOREIGN KEY (session_id) REFERENCES user_session (id)
);

-- Email links, password resets, phone codes and the second sign-in step.
CREATE TABLE one_time_token
(
    id         BIGINT      NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id    BIGINT      NOT NULL,
    purpose    VARCHAR(32) NOT NULL,
    token_hash CHAR(64)    NOT NULL,
    attempts   INT         NOT NULL DEFAULT 0,
    expires_at DATETIME(6) NOT NULL,
    used_at    DATETIME(6) NULL,
    INDEX idx_one_time_token_hash (token_hash),
    INDEX idx_one_time_token_user (user_id, purpose),
    CONSTRAINT fk_one_time_token_user FOREIGN KEY (user_id) REFERENCES user_account (id)
);

CREATE TABLE recovery_code
(
    user_id   BIGINT      NOT NULL,
    code_hash CHAR(64)    NOT NULL,
    used_at   DATETIME(6) NULL,
    PRIMARY KEY (user_id, code_hash),
    CONSTRAINT fk_recovery_code_user FOREIGN KEY (user_id) REFERENCES user_account (id)
);

-- Events are saved with the change they describe and sent to Kafka afterwards.
CREATE TABLE outbox
(
    id         BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    topic      VARCHAR(128) NOT NULL,
    event_key  VARCHAR(128) NOT NULL,
    payload    TEXT         NOT NULL,
    created_at DATETIME(6)  NOT NULL,
    sent_at    DATETIME(6)  NULL,
    INDEX idx_outbox_sent (sent_at, id)
);
