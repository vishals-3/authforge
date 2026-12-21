"""Core implementation. See ARCHITECTURE.md for the threat model."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional


class AuthError(Exception):
    """OAuth-style error: `error` is the wire code, str() is for logs."""

    def __init__(self, error: str, description: str = ""):
        super().__init__(f"{error}: {description}" if description else error)
        self.error = error
        self.description = description


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# ---------------------------------------------------------------- passwords

def hash_password(password: str, iterations: int = 210_000) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2-sha256${iterations}${_b64url(salt)}${_b64url(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters, salt, dk = stored.split("$")
        if scheme != "pbkdf2-sha256":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), _b64url_decode(salt), int(iters)
        )
    except Exception:
        return False
    return hmac.compare_digest(candidate, _b64url_decode(dk))


# --------------------------------------------------------------------- TOTP

def hotp(secret: bytes, counter: int, digits: int = 6) -> str:
    digest = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp(secret: bytes, at: float, period: int = 30, digits: int = 6) -> str:
    return hotp(secret, int(at // period), digits)


# -------------------------------------------------------------------- JWT

class Keyring:
    """HS256 signing keys with rotation.

    `rotate()` installs a new active key; previously active keys keep
    verifying until `retire()` removes them, so in-flight tokens survive
    a rotation but a compromised key can be killed immediately.
    """

    def __init__(self, active_kid: str, key: bytes):
        self._keys = {active_kid: key}
        self.active_kid = active_kid

    def rotate(self, kid: str, key: bytes) -> None:
        self._keys[kid] = key
        self.active_kid = kid

    def retire(self, kid: str) -> None:
        if kid == self.active_kid:
            raise AuthError("invalid_request", "cannot retire the active key")
        self._keys.pop(kid, None)

    def jwks_kids(self) -> list[str]:
        return sorted(self._keys)

    def sign(self, claims: dict) -> str:
        header = {"alg": "HS256", "typ": "JWT", "kid": self.active_kid}
        signing_input = (
            _b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
            + "."
            + _b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
        )
        sig = hmac.new(
            self._keys[self.active_kid], signing_input.encode(), hashlib.sha256
        ).digest()
        return signing_input + "." + _b64url(sig)

    def verify(self, token: str) -> dict:
        try:
            head_b64, payload_b64, sig_b64 = token.split(".")
            header = json.loads(_b64url_decode(head_b64))
            claims = json.loads(_b64url_decode(payload_b64))
            signature = _b64url_decode(sig_b64)
        except Exception:
            raise AuthError("invalid_token", "malformed JWT")
        # Algorithm is pinned: never trust the header to choose it. This
        # rejects alg=none and RS256->HS256 confusion by construction.
        if header.get("alg") != "HS256" or header.get("typ") != "JWT":
            raise AuthError("invalid_token", "unexpected alg/typ")
        key = self._keys.get(header.get("kid", ""))
        if key is None:
            raise AuthError("invalid_token", "unknown kid")
        expected = hmac.new(
            key, f"{head_b64}.{payload_b64}".encode(), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, signature):
            raise AuthError("invalid_token", "bad signature")
        return claims


# ------------------------------------------------------------------- policy

class PolicyEngine:
    """RBAC with wildcard permissions and deny-overrides.

    Permissions are `resource:action` (`docs:read`, `docs:*`, `*:*`).
    An explicit deny for any of the principal's roles beats every allow.
    """

    def __init__(self):
        self._allow: dict[str, set[str]] = {}
        self._deny: dict[str, set[str]] = {}

    def grant(self, role: str, *permissions: str) -> None:
        self._allow.setdefault(role, set()).update(permissions)

    def deny(self, role: str, *permissions: str) -> None:
        self._deny.setdefault(role, set()).update(permissions)

    @staticmethod
    def _matches(permission: str, action: str) -> bool:
        p_res, _, p_act = permission.partition(":")
        a_res, _, a_act = action.partition(":")
        return p_res in ("*", a_res) and p_act in ("*", a_act)

    def allowed(self, roles: Iterable[str], action: str) -> bool:
        roles = list(roles)
        for role in roles:
            if any(self._matches(p, action) for p in self._deny.get(role, ())):
                return False
        return any(
            self._matches(p, action)
            for role in roles
            for p in self._allow.get(role, ())
        )


# ------------------------------------------------------------------- server

@dataclass
class User:
    id: str
    username: str
    password_hash: str
    roles: tuple[str, ...] = ()
    totp_secret: Optional[bytes] = None
    disabled: bool = False
    _last_totp_counter: int = field(default=-1, repr=False)


@dataclass
class Client:
    id: str
    secret_hash: Optional[str] = None  # None => public client (PKCE only)
    redirect_uris: tuple[str, ...] = ()
    grants: tuple[str, ...] = ("authorization_code", "refresh_token")
    scopes: frozenset[str] = frozenset()

    @property
    def public(self) -> bool:
        return self.secret_hash is None


@dataclass
class _Code:
    client_id: str
    user_id: str
    redirect_uri: str
    scopes: frozenset[str]
    challenge: Optional[str]
    nonce: Optional[str]
    expires_at: float
    used: bool = False


@dataclass
class _Refresh:
    family: str
    generation: int
    client_id: str
    user_id: Optional[str]
    scopes: frozenset[str]
    expires_at: float
    used: bool = False
    revoked: bool = False


class AuthServer:
    def __init__(
        self,
        issuer: str,
        keyring: Keyring,
        clock: Callable[[], float] = time.time,
        code_ttl: float = 120,
        access_ttl: float = 900,
        refresh_ttl: float = 30 * 24 * 3600,
        leeway: float = 30,
    ):
        self.issuer = issuer
        self.keyring = keyring
        self.clock = clock
        self.code_ttl = code_ttl
        self.access_ttl = access_ttl
        self.refresh_ttl = refresh_ttl
        self.leeway = leeway
        self.users: dict[str, User] = {}
        self._by_username: dict[str, str] = {}
        self.clients: dict[str, Client] = {}
        self._codes: dict[str, _Code] = {}
        self._refresh: dict[str, _Refresh] = {}
        self._denylist: set[str] = set()          # revoked access-token jtis
        self._family_jtis: dict[str, set[str]] = {}
        self._failures: dict[str, list[float]] = {}
        self._lock_until: dict[str, float] = {}
        self._lock_count: dict[str, int] = {}
        self.audit: list[dict] = []

    # -- registration -----------------------------------------------------
    def register_user(self, user: User) -> User:
        self.users[user.id] = user
        self._by_username[user.username] = user.id
        return user

    def register_client(self, client: Client) -> Client:
        self.clients[client.id] = client
        return client

    def _log(self, event: str, **fields) -> None:
        self.audit.append({"at": self.clock(), "event": event, **fields})

    # -- authentication (password + optional TOTP, throttled) -------------
    def authenticate(
        self, username: str, password: str, ip: str = "",
        totp_code: Optional[str] = None,
    ) -> User:
        now = self.clock()
        key = f"{username}|{ip}"
        if self._lock_until.get(key, 0) > now:
            raise AuthError("temporarily_unavailable", "account locked, retry later")
        user = self.users.get(self._by_username.get(username, ""), None)
        ok = (
            user is not None
            and not user.disabled
            and verify_password(password, user.password_hash)
        )
        if ok and user.totp_secret is not None:
            ok = totp_code is not None and self._check_totp(user, totp_code, now)
        if not ok:
            self._record_failure(key, now)
            self._log("login_failed", username=username, ip=ip)
            # Same error for unknown user / bad password / bad TOTP.
            raise AuthError("invalid_grant", "invalid credentials")
        self._failures.pop(key, None)
        self._lock_count.pop(key, None)
        self._log("login_succeeded", user_id=user.id, ip=ip)
        return user

    def _record_failure(self, key: str, now: float) -> None:
        window = [t for t in self._failures.get(key, []) if now - t < 600]
        window.append(now)
        self._failures[key] = window
        if len(window) >= 5:
            count = self._lock_count.get(key, 0) + 1
            self._lock_count[key] = count
            self._lock_until[key] = now + min(60 * (2 ** (count - 1)), 3600)
            self._failures[key] = []

    def _check_totp(self, user: User, code: str, now: float) -> bool:
        counter = int(now // 30)
        for candidate in (counter - 1, counter, counter + 1):
            if candidate <= user._last_totp_counter:
                continue  # replay: a counter may be spent only once
            if hmac.compare_digest(hotp(user.totp_secret, candidate), code):
                user._last_totp_counter = candidate
                return True
        return False

    # -- authorization endpoint -------------------------------------------
    def authorize(
        self, client_id: str, redirect_uri: str, user_id: str,
        scope: str = "", code_challenge: Optional[str] = None,
        code_challenge_method: Optional[str] = None,
        nonce: Optional[str] = None, response_type: str = "code",
    ) -> str:
        client = self._client(client_id)
        if response_type != "code":
            raise AuthError("unsupported_response_type", response_type)
        if "authorization_code" not in client.grants:
            raise AuthError("unauthorized_client", "grant not allowed")
        # Exact string match only: prefix/subdomain matching is how open
        # redirectors and code interception happen.
        if redirect_uri not in client.redirect_uris:
            raise AuthError("invalid_request", "redirect_uri not registered")
        if user_id not in self.users or self.users[user_id].disabled:
            raise AuthError("invalid_grant", "unknown or disabled user")
        scopes = self._check_scopes(client, scope)
        if client.public and not code_challenge:
            raise AuthError("invalid_request", "PKCE required for public clients")
        if code_challenge and code_challenge_method != "S256":
            raise AuthError("invalid_request", "only S256 PKCE is supported")
        code = secrets.token_urlsafe(32)
        self._codes[_sha256_hex(code)] = _Code(
            client_id, user_id, redirect_uri, scopes, code_challenge,
            nonce, self.clock() + self.code_ttl,
        )
        self._log("code_issued", client_id=client_id, user_id=user_id)
        return code

    # -- token endpoint ----------------------------------------------------
    def token(self, grant_type: str, **params) -> dict:
        handler = {
            "authorization_code": self._grant_code,
            "refresh_token": self._grant_refresh,
            "client_credentials": self._grant_client_credentials,
        }.get(grant_type)
        if handler is None:
            raise AuthError("unsupported_grant_type", grant_type)
        return handler(**params)

    def _grant_code(self, code: str, client_id: str, redirect_uri: str,
                    client_secret: Optional[str] = None,
                    code_verifier: Optional[str] = None) -> dict:
        client = self._client(client_id)
        self._check_client_secret(client, client_secret)
        record = self._codes.get(_sha256_hex(code))
        if record is None or record.used or record.expires_at < self.clock():
            raise AuthError("invalid_grant", "code invalid, used, or expired")
        record.used = True  # single-use even if a later check fails
        if record.client_id != client_id or record.redirect_uri != redirect_uri:
            raise AuthError("invalid_grant", "code not bound to this client/redirect")
        if record.challenge:
            if not code_verifier:
                raise AuthError("invalid_request", "code_verifier required")
            digest = hashlib.sha256(code_verifier.encode()).digest()
            if not hmac.compare_digest(_b64url(digest), record.challenge):
                raise AuthError("invalid_grant", "PKCE verification failed")
        family = secrets.token_urlsafe(16)
        return self._issue(client, record.user_id, record.scopes, family,
                           nonce=record.nonce)

    def _grant_refresh(self, refresh_token: str, client_id: str,
                       client_secret: Optional[str] = None,
                       scope: Optional[str] = None) -> dict:
        client = self._client(client_id)
        self._check_client_secret(client, client_secret)
        record = self._refresh.get(_sha256_hex(refresh_token))
        if record is None or record.revoked or record.expires_at < self.clock():
            raise AuthError("invalid_grant", "refresh token invalid or expired")
        if record.used:
            # Reuse of a rotated token means it was copied: kill the whole
            # family (every refresh generation + live access tokens).
            self._revoke_family(record.family)
            self._log("refresh_reuse_detected", family=record.family,
                      user_id=record.user_id)
            raise AuthError("invalid_grant", "refresh token reuse detected")
        if record.client_id != client_id:
            raise AuthError("invalid_grant", "refresh token bound to another client")
        scopes = record.scopes
        if scope is not None:  # narrowing allowed, widening never
            scopes = self._check_scopes(client, scope)
            if not scopes <= record.scopes:
                raise AuthError("invalid_scope", "cannot widen scope on refresh")
        record.used = True
        return self._issue(client, record.user_id, scopes, record.family,
                           generation=record.generation + 1)

    def _grant_client_credentials(self, client_id: str,
                                  client_secret: Optional[str] = None,
                                  scope: str = "") -> dict:
        client = self._client(client_id)
        if client.public:
            raise AuthError("unauthorized_client", "public clients have no secret")
        self._check_client_secret(client, client_secret)
        if "client_credentials" not in client.grants:
            raise AuthError("unauthorized_client", "grant not allowed")
        scopes = self._check_scopes(client, scope)
        result = self._issue(client, None, scopes, secrets.token_urlsafe(16),
                             with_refresh=False)
        return result

    def _issue(self, client: Client, user_id: Optional[str],
               scopes: frozenset[str], family: str, generation: int = 0,
               nonce: Optional[str] = None, with_refresh: bool = True) -> dict:
        now = int(self.clock())
        jti = secrets.token_urlsafe(16)
        claims = {
            "iss": self.issuer,
            "sub": user_id or client.id,
            "aud": client.id,
            "client_id": client.id,
            "scope": " ".join(sorted(scopes)),
            "iat": now,
            "exp": now + int(self.access_ttl),
            "jti": jti,
        }
        if user_id and user_id in self.users:
            claims["roles"] = list(self.users[user_id].roles)
        access = self.keyring.sign(claims)
        self._family_jtis.setdefault(family, set()).add(jti)
        result = {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": int(self.access_ttl),
            "scope": claims["scope"],
        }
        if with_refresh and "refresh_token" in client.grants:
            refresh = secrets.token_urlsafe(32)
            self._refresh[_sha256_hex(refresh)] = _Refresh(
                family, generation, client.id, user_id, scopes,
                self.clock() + self.refresh_ttl,
            )
            result["refresh_token"] = refresh
        if "openid" in scopes and user_id:
            id_claims = {
                "iss": self.issuer, "sub": user_id, "aud": client.id,
                "iat": now, "exp": now + int(self.access_ttl),
            }
            if nonce:
                id_claims["nonce"] = nonce
            result["id_token"] = self.keyring.sign(id_claims)
        self._log("token_issued", client_id=client.id, user_id=user_id,
                  family=family, generation=generation)
        return result

    # -- verification / introspection / revocation -------------------------
    def verify_access(self, token: str, audience: Optional[str] = None) -> dict:
        claims = self.keyring.verify(token)
        now = self.clock()
        if claims.get("iss") != self.issuer:
            raise AuthError("invalid_token", "wrong issuer")
        if audience is not None and claims.get("aud") != audience:
            raise AuthError("invalid_token", "wrong audience")
        if claims.get("exp", 0) + self.leeway < now:
            raise AuthError("invalid_token", "expired")
        if claims.get("iat", 0) - self.leeway > now:
            raise AuthError("invalid_token", "issued in the future")
        if claims.get("jti") in self._denylist:
            raise AuthError("invalid_token", "revoked")
        return claims

    def introspect(self, token: str) -> dict:
        record = self._refresh.get(_sha256_hex(token))
        if record is not None:
            active = (not record.used and not record.revoked
                      and record.expires_at >= self.clock())
            return {"active": active, "client_id": record.client_id,
                    "sub": record.user_id, "scope": " ".join(sorted(record.scopes)),
                    "exp": int(record.expires_at), "token_type": "refresh_token"}
        try:
            claims = self.verify_access(token)
        except AuthError:
            return {"active": False}
        return {"active": True, **claims, "token_type": "Bearer"}

    def revoke(self, token: str) -> None:
        record = self._refresh.get(_sha256_hex(token))
        if record is not None:
            self._revoke_family(record.family)
            return
        try:
            claims = self.keyring.verify(token)
        except AuthError:
            return  # RFC 7009: revoking an invalid token still succeeds
        if claims.get("jti"):
            self._denylist.add(claims["jti"])

    def _revoke_family(self, family: str) -> None:
        for record in self._refresh.values():
            if record.family == family:
                record.revoked = True
        self._denylist.update(self._family_jtis.get(family, ()))

    # -- helpers ------------------------------------------------------------
    def _client(self, client_id: str) -> Client:
        client = self.clients.get(client_id)
        if client is None:
            raise AuthError("invalid_client", "unknown client")
        return client

    def _check_client_secret(self, client: Client,
                             secret: Optional[str]) -> None:
        if client.public:
            return
        if not secret or not verify_password(secret, client.secret_hash):
            raise AuthError("invalid_client", "bad client secret")

    def _check_scopes(self, client: Client, scope: str) -> frozenset[str]:
        scopes = frozenset(scope.split()) if scope else client.scopes
        if not scopes <= client.scopes:
            raise AuthError("invalid_scope", "scope not allowed for client")
        return scopes
