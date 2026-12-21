"""authforge: OAuth 2.1 / OIDC-style authorization-server core.

Dependency-free Python. Transport-agnostic: callers own HTTP, TLS, and
persistence; this package owns the security-critical state machines —
authorization codes with PKCE, refresh-token rotation with reuse
detection, JWT signing with key rotation, TOTP MFA, login throttling,
and an RBAC/deny-override policy engine.
"""

from .auth import (
    AuthError,
    AuthServer,
    Client,
    Keyring,
    PolicyEngine,
    User,
    hash_password,
    hotp,
    totp,
    verify_password,
)

__all__ = [
    "AuthError",
    "AuthServer",
    "Client",
    "Keyring",
    "PolicyEngine",
    "User",
    "hash_password",
    "hotp",
    "totp",
    "verify_password",
]
