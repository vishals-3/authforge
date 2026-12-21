# authforge

[![CI](https://github.com/vishals-3/authforge/actions/workflows/ci.yml/badge.svg)](https://github.com/vishals-3/authforge/actions/workflows/ci.yml)

An OAuth 2.1 / OIDC-style authorization-server core in dependency-free
Python 3.11+ — the identity layer behind "Sign in with …", API keys for
services, and session tokens for apps. Transport-agnostic: you own HTTP,
TLS, and persistence; authforge owns the security-critical state machines
that are easy to get subtly wrong.

## What's implemented

- **Authorization-code flow with PKCE (S256)** — required for public
  clients, exact-match redirect URIs (no prefix/subdomain matching),
  single-use codes with a 120s TTL, codes bound to client + redirect +
  user + scope + nonce. A code is burned on first presentation even if a
  later check fails.
- **Refresh-token rotation with reuse detection** — every refresh mints a
  new token in the same family; replaying a rotated token is treated as
  theft and revokes the entire family, including live access tokens.
  Scope can narrow on refresh, never widen.
- **JWT access + ID tokens (HS256)** — algorithm pinned server-side
  (`alg=none` and RS256→HS256 confusion rejected by construction),
  `kid` keyring with rotation (old keys verify until retired, so
  in-flight tokens survive rotation; a compromised key dies instantly),
  issuer/audience/expiry checks with leeway, `jti` denylist.
- **Client-credentials grant** for service-to-service tokens (no refresh
  token issued), **introspection** (RFC 7662) and **revocation**
  (RFC 7009) for both token types. Codes and refresh tokens are stored
  only as SHA-256 hashes.
- **Password + TOTP MFA login** — PBKDF2-HMAC-SHA256 password hashing,
  RFC 6238 TOTP with ±1-step window and replay prevention (a counter can
  be spent once), per account+IP throttling with exponential lockout,
  and one indistinguishable error for unknown user / bad password / bad
  code.
- **RBAC policy engine** — `resource:action` permissions with wildcards
  and deny-overrides (an explicit deny on any role beats every allow).
- **Audit log** of logins, code issuance, token issuance, and
  refresh-reuse events. Clock is injectable, so every expiry path is
  deterministically testable.

## Measured

Single thread, in-process (`python3 bench/bench.py 20000`):

| Operation | Throughput |
|---|---|
| Full PKCE flow (authorize + token exchange) | ~12,100 flows/s |
| JWT verify (signature + claims + denylist) | ~50,700 verifies/s |
| Policy evaluation | ~342,000 evals/s |

## Quickstart

```python
from authforge import AuthServer, Client, Keyring, User, hash_password

server = AuthServer("https://auth.example.com", Keyring("k1", b"signing-key"))
server.register_user(User("u1", "vishal", hash_password("hunter2"),
                          roles=("admin",)))
server.register_client(Client(
    "mobile", redirect_uris=("myapp://callback",),
    scopes=frozenset({"openid", "docs:read"})))

code = server.authorize("mobile", "myapp://callback", "u1",
                        scope="openid docs:read",
                        code_challenge=challenge,
                        code_challenge_method="S256")
tokens = server.token("authorization_code", code=code, client_id="mobile",
                      redirect_uri="myapp://callback",
                      code_verifier=verifier)
claims = server.verify_access(tokens["access_token"], audience="mobile")
```

## Tests

```bash
python3 -m unittest discover -s tests -v   # 17 tests
python3 bench/bench.py
```

Coverage includes the RFC 6238 TOTP test vector, code replay, PKCE
mismatch, redirect-URI lookalikes, refresh reuse killing the family,
scope widening, `alg=none` forgery, key rotation/retirement, lockout
and recovery, TOTP replay, and deny-overrides.

## Honest limits

- HS256 only (shared-secret signing). A production IdP serving third
  parties wants RS256/ES256 + published JWKS; the keyring/`kid` design
  carries over, the signer does not.
- In-memory stores. The hash-keyed code/refresh/denylist maps map
  directly onto Redis/Postgres tables, but durability and multi-instance
  revocation propagation are the deployer's problem.
- No consent screen, discovery document, dynamic client registration,
  device flow, or PAR/DPoP/mTLS sender-constraining.
- PBKDF2, not Argon2id (stdlib constraint); iteration count is tunable.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the threat model and the
reasoning behind each state machine. MIT licensed.
