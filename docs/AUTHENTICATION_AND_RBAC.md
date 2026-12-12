# Authentication & RBAC

## JWT & Password Storage
- **Password Hashing:** Salted bcrypt (`bcrypt.hashpw`, configurable `BCRYPT_ROUNDS=12`, enforced 8-72 UTF-8 byte ceiling). Passwords are never stored or serialized (`UserOut` omits `password_hash`).
- **Token Issuance (`POST /api/auth/login`):** Stateless HS256 JWT (`PyJWT`) with `sub` (UUID), `username`, `email`, `role`, `iss="threatnexus"`, `type="access"`, `jti`, `iat`, and `exp` (default 240 min).
- **Frontend Token Handling:** Stored in memory (`services/api.js`) with `sessionStorage` fallback because FastAPI does not issue `HttpOnly` refresh cookies (`localStorage` is never used). Trade-off: mitigates cross-tab persistence, but any XSS could still read `sessionStorage`; mitigated by strict React escaping and Nginx CSP.
- **Rate Limiting:** `POST /api/auth/login` is protected by a sliding-window rate limiter (`RATE_LIMIT_LOGIN_PER_MIN=20`, returns `429` + `Retry-After`).

## Role × Permission Matrix (Enforced Server-Side in `backend/app/security/authorization.py`)

| Permission | ADMIN | ANALYST | RESPONDER | VIEWER |
|---|---|---|---|---|
| `iocs:read`, `intel:read`, `incidents:read`, `evidence:read` | Yes | Yes | Yes | Yes |
| `iocs:write`, `intel:sync` | Yes | Yes | No | No |
| `incidents:write` (transition, notes, orchestrate, correlate) | Yes | Yes | Yes | No |
| `incidents:respond`, `evidence:write` (upload, verify, actions) | Yes | No | Yes | No |
| `audit:read`, `users:manage`, `settings:manage` | Yes | No | No | No |
