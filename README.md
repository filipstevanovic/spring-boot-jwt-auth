# spring-boot-jwt-auth

Stateless JWT authentication and role-based authorization with Spring Boot 4, Spring Security and
PostgreSQL. Java 25.

Users register or log in with email and password and get a short-lived signed token; every other
endpoint needs that token in an `Authorization: Bearer` header. The point is the details that tutorials
usually skip: a signing key that is never in the source, bad tokens that end in `401` instead of a
`500`, and tests that run against a real database.

## Run it

```bash
docker compose up -d                     # local PostgreSQL
export JWT_SECRET=$(openssl rand -base64 32)
./mvnw spring-boot:run
```

The application **refuses to start without `JWT_SECRET`** (Base64, at least 32 bytes). Other settings
have local defaults and can be overridden: `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `JWT_EXPIRATION`
(default `15m`).

```bash
# register (returns a token), then call a protected endpoint with it
TOKEN=$(curl -s -X POST localhost:8080/api/v1/auth/register -H 'Content-Type: application/json' \
  -d '{"firstname":"Ada","lastname":"Lovelace","email":"ada@example.com","password":"secret123"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

curl -H "Authorization: Bearer $TOKEN" localhost:8080/api/v1/demo-controller
```

## API

| Method and path | Access | Result |
|---|---|---|
| `POST /api/v1/auth/register` | public | `201` with a token; `409` if the email exists; `400` with field details if invalid |
| `POST /api/v1/auth/authenticate` | public | `200` with a token; `401` for wrong password **or** unknown email (same body, so accounts cannot be enumerated) |
| `GET /api/v1/demo-controller` | any valid token | `200` |
| `GET /api/v1/admin` | token with the `ADMIN` role | `200`; `403` for a regular user |
| `GET /actuator/health` | public | `200` |

A missing, malformed, tampered, expired or stale token (user deleted since) is always `401`.
Registration always creates a `USER`; there is deliberately no way to self-register an admin.

## Design notes

- **The signing key comes from configuration** (`app.jwt.secret`, bound and validated by
  `JwtProperties`) and the service checks its length when it starts. An earlier version of this
  project had the key hard-coded in `JwtService`; anything that has ever been committed that way
  should be treated as public.
- **A bad token is "not authenticated", not an error.** `JwtAuthenticationFilter` catches parse
  failures and lets the request continue unauthenticated, and the entry point answers `401`.
  Otherwise a forged token produced a `500`.
- **`/error` is permitted.** On a real servlet container a denied request is re-dispatched to
  `/error`; if that required authentication, a correct `403` became a `401`. MockMvc does not do the
  error dispatch, so a test makes a real HTTP call to guard this.
- **Authorization** is `@PreAuthorize("hasAuthority('ADMIN')")` with method security enabled.
- **Passwords** are BCrypt hashes; the email column has a unique constraint, which is also what
  settles two concurrent registrations of the same address.
- **Time is injected** (`Clock`), so token expiry is tested without sleeping.
- Tokens are HS256 and valid for 15 minutes by default. There are no refresh tokens or revocation.

## Tests

```bash
./mvnw verify
```

31 tests: `JwtService` unit tests (round trip, expiry, tampering, wrong key, bad secrets), startup
validation of the configuration, and an end-to-end suite on a **real PostgreSQL started by
Testcontainers** (registration, login, every kind of bad token, validation, roles, real HTTP).
Needs a running Docker daemon. `verify` also runs a JaCoCo check and **fails the build below 80% line
coverage** (currently 98%). CI runs the same command on every push.

## Known limitations

A demo, and it says so:

- The schema comes from Hibernate (`ddl-auto: update`); a real service would use migrations.
- No refresh tokens, token revocation, logout, rate limiting or account lockout.
- Registration does not verify the email address.

## License

MIT, see [LICENSE](LICENSE).
