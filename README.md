# Auth service

Accounts, sign-in, sessions and tokens.

Part of a ride-hailing backend built from microservices. [uber-springboot-platform](https://github.com/vdroid1331/uber-springboot-platform) has the overview, the infrastructure and the scripts that start everything.

## What it does

- Rider and driver signup. Each signup is saved with a `user.registered` event, which is then sent to Kafka (outbox pattern).
- Access tokens (JWT, RS256) that last 15 minutes. Other services check them with the public keys at `/.well-known/jwks.json`.
- Refresh tokens that are stored hashed and replaced on every use. Using an old one again ends the session.
- Email verification, password reset, phone codes, and a list of sessions with "sign out everywhere".
- Staff sign-in with a mandatory authenticator code (TOTP) and recovery codes.
- Rate limits in Redis, and a 15 minute lockout after 10 wrong passwords.

Tokens only travel in `HttpOnly` cookies, never in a response body.

## API

All paths start with `/api/v1/auth`. The full list is at `/swagger-ui.html` while it runs.

| Path | Purpose |
|---|---|
| `POST /signup/rider`, `/signup/driver` | Create an account |
| `POST /signin`, `/signin/totp` | Sign in, and the second step for staff |
| `POST /refresh`, `/signout` | Renew or end the session |
| `GET /me`, `/sessions` | The signed-in account and its sessions |
| `DELETE /sessions/{id}`, `/sessions` | End one session, or all |
| `POST /email/link`, `/email/verify` | Verify the email address |
| `POST /phone/code`, `/phone/verify` | Verify the phone number |
| `POST /password/forgot`, `/password/reset`, `PUT /password` | Reset or change the password |

## Roles

`RIDER`, `DRIVER`, `SUPPORT_AGENT`, `OPS_MANAGER`, `FINANCE` and `SUPER_ADMIN`. Each role maps to permissions such as `driver:approve` in the database, and code checks the permissions.

The first super admin is created from `ADMIN_EMAIL` and `ADMIN_PASSWORD` when the service starts and there is none yet.

## Run

Java 25 and Docker are needed, and [UberSpringboot-Common](https://github.com/vdroid1331/UberSpringboot-Common) cloned next to this folder as `UberCommon`. It uses MySQL, Redis, Kafka and a mail server.

```bash
./gradlew build
```

builds it and runs the tests, which start their own containers. To run it with everything else, use `scripts/start-all.sh` in the platform repo. It listens on port 7475.
