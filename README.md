# Auth Service - Master README

## Architecture Overview
The Auth Service is a stateless, production-grade identity microservice built with Java 21, Spring Boot 4.x, and Spring Security 7. It provides robust user registration, authentication (password + optional TOTP MFA), token lifecycle management (ES256 access tokens and rotating opaque refresh tokens), audit logging, and outbox event publishing to Kafka.

### Key Architectural Layers:
- **Web Layer**: Thin REST controllers (`/api/v1/...` and `/.well-known/jwks.json`) enforcing bean validation, returning no-store cache headers, and delegating business logic entirely to services.
- **Security Layer**: Stateless Spring Security configuration, resource server JWT authentication, custom revocation validator (checking JTI blacklists and user version timestamps `uvt`), and rate limiting filters.
- **Service Layer**: Business logic enclosed in transactional boundaries (`@Transactional`), implementing password hashing (Argon2id), constant-time comparisons (`MessageDigest.isEqual`), timing attack mitigations, brute-force lockout tracking, and token reuse detection.
- **Infrastructure Layer**: AES-GCM cryptography for sensitive secrets/keys using a 32-byte master key, Redis integration for rate limits, MFA challenges, revocation flags, Kafka outbox publisher for reliable event delivery.
- **Data Layer**: PostgreSQL database managed via Flyway migrations with strict foreign keys and indexes.

## API Contracts & Endpoints
- `POST /api/v1/auth/register` - Register a new user (enumeration-safe).
- `POST /api/v1/auth/verify-email` - Verify email address with a one-time token.
- `POST /api/v1/auth/login` - Authenticate with email/password (supports optional MFA challenge).
- `POST /api/v1/auth/mfa/verify` - Verify second-factor TOTP or recovery code.
- `POST /api/v1/auth/token/refresh` - Refresh access tokens with rotation and reuse detection.
- `POST /api/v1/auth/password/forgot` - Request password reset (enumeration-safe).
- `POST /api/v1/auth/password/reset` - Reset password using one-time token.
- `GET  /api/v1/.well-known/jwks.json` - JWKS public key set.
- `POST /api/v1/auth/logout` - Revoke current refresh token / session.
- `POST /api/v1/auth/logout-all` - Revoke all sessions for user.
- `GET  /api/v1/auth/sessions` - List active user sessions.
- `DELETE /api/v1/auth/sessions/{sessionId}` - Revoke specific session.
- `GET  /api/v1/users/me` - Get current user profile.
- `POST /api/v1/auth/mfa/enroll` - Enroll in TOTP MFA.
- `POST /api/v1/auth/mfa/confirm` - Confirm MFA setup and generate recovery codes.
- `POST /api/v1/auth/mfa/disable` - Disable MFA.
- `POST /api/v1/auth/password/change` - Change account password.
- `POST /api/v1/admin/users/{id}/lock` - Admin lock user account.
- `POST /api/v1/admin/users/{id}/unlock` - Admin unlock user account.
- `GET  /actuator/health/liveness` & `readiness` - Liveness/readiness probes.

## Build Order & Dependency Graph
Files are built strictly in the 10-step order specified in the PRD, from Flyway migrations up to Controllers and entry points. Each file depends only on files listed before it, the JDK, and approved Spring Boot libraries.