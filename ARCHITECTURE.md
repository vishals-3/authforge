# authforge architecture

## Shape

One `AuthServer` object holds users, clients, and three hash-keyed token
stores (authorization codes, refresh tokens, revoked access-token
`jti`s), plus login-throttling state and an audit log. Everything is
transport-agnostic: methods take the parameters an HTTP layer would parse
and return the dicts it would serialize, raising `AuthError` with the
OAuth wire error code (`invalid_grant`, `invalid_client`, …). The clock
is injected, which makes every TTL, lockout, and TOTP window
deterministically testable without sleeping.

## Threat model → mechanism

| Attack | Defense |
|---|---|
| Stolen authorization code replayed | Single-use, 120s TTL, burned on first presentation even if a later check fails; bound to client + redirect URI |
| Code interception (malicious app claims the redirect) | PKCE S256 mandatory for public clients; verifier never leaves the legitimate client |
| Open redirector / lookalike redirect URI | Exact string match against the registered list only |
| Stolen refresh token | Rotation on every use + reuse detection: replaying a rotated token revokes the whole family (all generations + live access tokens) |
| Scope escalation | Scopes must be a subset of the client's registered scopes at authorize time; refresh may narrow, never widen |
| JWT `alg=none` / algorithm confusion | Algorithm pinned server-side; the header is checked, never obeyed |
| Signing-key compromise | `kid` keyring: rotate to a new active key instantly, retire the compromised one; old-but-unretired keys keep verifying so rotation alone doesn't log everyone out |
| Database leak | Codes and refresh tokens stored as SHA-256 hashes; passwords PBKDF2-HMAC-SHA256 with per-user salt; client secrets likewise |
| Credential stuffing | Per account+IP failure window, exponential lockout, identical error for unknown user / wrong password / wrong TOTP |
| TOTP replay within its validity window | Each counter value can be spent once per user |
| Revoked token still accepted | `jti` denylist checked on every `verify_access`; family revocation denylists every access token the family minted |

## Why refresh families

Rotation alone only bounds the window a stolen refresh token works in.
The family is what makes theft *detectable*: the legitimate client and
the thief cannot both keep refreshing — whoever presents an
already-rotated token second triggers family revocation and an audit
event. The cost is that a client which loses the newest token (crash
mid-rotation) must log in again; that is the correct trade for a
security boundary, and it is the behavior RFC 9700 (OAuth 2.0 Security
BCP) recommends.

## What is deliberately out of scope

HTTP/TLS termination, persistence, consent UX, discovery/JWKS
publication, asymmetric signing, sender-constrained tokens (DPoP/mTLS),
and federation. Each is a layer that sits around this core rather than
inside it; the README lists them as limits rather than implying
coverage.
