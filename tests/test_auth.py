import base64
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from authforge import (  # noqa: E402
    AuthError, AuthServer, Client, Keyring, PolicyEngine, User,
    hash_password, totp, verify_password,
)


def pkce_pair(verifier="a" * 43):
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


class Clock:
    def __init__(self, t=1_700_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def make_server():
    clock = Clock()
    server = AuthServer("https://auth.example.com",
                        Keyring("k1", b"secret-key-one"), clock=clock)
    server.register_user(User("u1", "vishal", hash_password("hunter2", 1_000),
                              roles=("admin",)))
    server.register_client(Client(
        "web", secret_hash=hash_password("web-secret", 1_000),
        redirect_uris=("https://app.example.com/callback",),
        scopes=frozenset({"openid", "docs:read", "docs:write"})))
    server.register_client(Client(
        "mobile", redirect_uris=("myapp://callback",),
        scopes=frozenset({"openid", "docs:read"})))
    server.register_client(Client(
        "svc", secret_hash=hash_password("svc-secret", 1_000),
        grants=("client_credentials",),
        scopes=frozenset({"jobs:run"})))
    return server, clock


def login_flow(server, client_id="mobile", redirect="myapp://callback",
               scope="openid docs:read", secret=None):
    verifier, challenge = pkce_pair()
    code = server.authorize(client_id, redirect, "u1", scope=scope,
                            code_challenge=challenge,
                            code_challenge_method="S256", nonce="n-1")
    return server.token("authorization_code", code=code, client_id=client_id,
                        redirect_uri=redirect, client_secret=secret,
                        code_verifier=verifier)


class TestPasswordsAndTotp(unittest.TestCase):
    def test_password_roundtrip_and_wrong(self):
        stored = hash_password("correct horse", 1_000)
        self.assertTrue(verify_password("correct horse", stored))
        self.assertFalse(verify_password("wrong", stored))
        self.assertFalse(verify_password("correct horse", "garbage"))

    def test_totp_rfc6238_vector(self):
        # RFC 6238 SHA-1 test secret, T=59 -> 94287082 (8 digits)
        secret = b"12345678901234567890"
        self.assertEqual(totp(secret, 59, digits=8), "94287082")


class TestCodeFlow(unittest.TestCase):
    def test_pkce_flow_issues_tokens_and_id_token(self):
        server, _ = make_server()
        tokens = login_flow(server)
        claims = server.verify_access(tokens["access_token"], audience="mobile")
        self.assertEqual(claims["sub"], "u1")
        self.assertEqual(claims["roles"], ["admin"])
        id_claims = server.keyring.verify(tokens["id_token"])
        self.assertEqual(id_claims["nonce"], "n-1")
        self.assertIn("refresh_token", tokens)

    def test_code_single_use(self):
        server, _ = make_server()
        verifier, challenge = pkce_pair()
        code = server.authorize("mobile", "myapp://callback", "u1",
                                code_challenge=challenge,
                                code_challenge_method="S256")
        server.token("authorization_code", code=code, client_id="mobile",
                     redirect_uri="myapp://callback", code_verifier=verifier)
        with self.assertRaises(AuthError):
            server.token("authorization_code", code=code, client_id="mobile",
                         redirect_uri="myapp://callback",
                         code_verifier=verifier)

    def test_pkce_required_for_public_and_verifier_checked(self):
        server, _ = make_server()
        with self.assertRaises(AuthError):  # no challenge
            server.authorize("mobile", "myapp://callback", "u1")
        _, challenge = pkce_pair()
        code = server.authorize("mobile", "myapp://callback", "u1",
                                code_challenge=challenge,
                                code_challenge_method="S256")
        with self.assertRaises(AuthError):  # wrong verifier
            server.token("authorization_code", code=code, client_id="mobile",
                         redirect_uri="myapp://callback",
                         code_verifier="b" * 43)

    def test_redirect_exact_match_and_scope_subset(self):
        server, _ = make_server()
        _, challenge = pkce_pair()
        for bad in ("myapp://callback.evil.com", "myapp://callback/",
                    "myapp://callback?x=1"):
            with self.assertRaises(AuthError):
                server.authorize("mobile", bad, "u1",
                                 code_challenge=challenge,
                                 code_challenge_method="S256")
        with self.assertRaises(AuthError):  # docs:write not allowed for mobile
            server.authorize("mobile", "myapp://callback", "u1",
                             scope="docs:write", code_challenge=challenge,
                             code_challenge_method="S256")

    def test_code_expiry(self):
        server, clock = make_server()
        verifier, challenge = pkce_pair()
        code = server.authorize("mobile", "myapp://callback", "u1",
                                code_challenge=challenge,
                                code_challenge_method="S256")
        clock.t += 121
        with self.assertRaises(AuthError):
            server.token("authorization_code", code=code, client_id="mobile",
                         redirect_uri="myapp://callback",
                         code_verifier=verifier)


class TestRefreshRotation(unittest.TestCase):
    def test_rotation_and_reuse_kills_family(self):
        server, _ = make_server()
        first = login_flow(server)
        second = server.token("refresh_token",
                              refresh_token=first["refresh_token"],
                              client_id="mobile")
        self.assertNotEqual(first["refresh_token"], second["refresh_token"])
        # Replay the rotated token: family must die, including the
        # legitimately rotated successor and live access tokens.
        with self.assertRaises(AuthError):
            server.token("refresh_token",
                         refresh_token=first["refresh_token"],
                         client_id="mobile")
        with self.assertRaises(AuthError):
            server.token("refresh_token",
                         refresh_token=second["refresh_token"],
                         client_id="mobile")
        with self.assertRaises(AuthError):
            server.verify_access(second["access_token"])
        self.assertFalse(server.introspect(second["refresh_token"])["active"])
        self.assertTrue(any(e["event"] == "refresh_reuse_detected"
                            for e in server.audit))

    def test_refresh_scope_narrow_ok_widen_rejected(self):
        server, _ = make_server()
        first = login_flow(server)
        narrowed = server.token("refresh_token",
                                refresh_token=first["refresh_token"],
                                client_id="mobile", scope="docs:read")
        self.assertEqual(narrowed["scope"], "docs:read")
        with self.assertRaises(AuthError):
            server.token("refresh_token",
                         refresh_token=narrowed["refresh_token"],
                         client_id="mobile", scope="openid docs:read")


class TestClientCredentialsAndRevocation(unittest.TestCase):
    def test_client_credentials_no_refresh(self):
        server, _ = make_server()
        tokens = server.token("client_credentials", client_id="svc",
                              client_secret="svc-secret", scope="jobs:run")
        self.assertNotIn("refresh_token", tokens)
        self.assertEqual(server.verify_access(tokens["access_token"])["sub"],
                         "svc")
        with self.assertRaises(AuthError):
            server.token("client_credentials", client_id="svc",
                         client_secret="nope")

    def test_revoke_access_and_refresh(self):
        server, _ = make_server()
        tokens = login_flow(server)
        server.revoke(tokens["access_token"])
        with self.assertRaises(AuthError):
            server.verify_access(tokens["access_token"])
        server.revoke(tokens["refresh_token"])
        self.assertFalse(server.introspect(tokens["refresh_token"])["active"])
        server.revoke("not-a-token")  # RFC 7009: still succeeds


class TestJwtAndKeys(unittest.TestCase):
    def test_expiry_audience_and_tamper(self):
        server, clock = make_server()
        tokens = login_flow(server)
        with self.assertRaises(AuthError):
            server.verify_access(tokens["access_token"], audience="web")
        head, payload, sig = tokens["access_token"].split(".")
        forged = head + "." + payload[:-2] + "AA." + sig
        with self.assertRaises(AuthError):
            server.verify_access(forged)
        clock.t += 901 + 31  # past exp + leeway
        with self.assertRaises(AuthError):
            server.verify_access(tokens["access_token"])

    def test_alg_none_rejected(self):
        server, _ = make_server()
        def b64(obj):
            import json
            return base64.urlsafe_b64encode(
                json.dumps(obj).encode()).rstrip(b"=").decode()
        forged = b64({"alg": "none", "typ": "JWT"}) + "." + \
            b64({"iss": server.issuer, "sub": "u1", "exp": 9_999_999_999}) + "."
        with self.assertRaises(AuthError):
            server.verify_access(forged)

    def test_key_rotation_and_retire(self):
        server, _ = make_server()
        old = login_flow(server)
        server.keyring.rotate("k2", b"secret-key-two")
        server.verify_access(old["access_token"])  # old key still verifies
        new = login_flow(server)
        server.keyring.retire("k1")
        with self.assertRaises(AuthError):
            server.verify_access(old["access_token"])
        server.verify_access(new["access_token"])


class TestLoginThrottlingAndMfa(unittest.TestCase):
    def test_lockout_after_five_failures_then_recovers(self):
        server, clock = make_server()
        for _ in range(5):
            with self.assertRaises(AuthError):
                server.authenticate("vishal", "wrong", ip="1.2.3.4")
        with self.assertRaises(AuthError):  # locked even with right password
            server.authenticate("vishal", "hunter2", ip="1.2.3.4")
        clock.t += 61
        self.assertEqual(
            server.authenticate("vishal", "hunter2", ip="1.2.3.4").id, "u1")

    def test_totp_required_and_replay_rejected(self):
        server, clock = make_server()
        user = server.users["u1"]
        user.totp_secret = b"12345678901234567890"
        code = totp(user.totp_secret, clock.t)
        with self.assertRaises(AuthError):
            server.authenticate("vishal", "hunter2")  # missing MFA
        server.authenticate("vishal", "hunter2", totp_code=code)
        with self.assertRaises(AuthError):  # same code again = replay
            server.authenticate("vishal", "hunter2", totp_code=code)


class TestPolicy(unittest.TestCase):
    def test_wildcards_and_deny_overrides(self):
        policy = PolicyEngine()
        policy.grant("viewer", "docs:read")
        policy.grant("editor", "docs:*")
        policy.grant("admin", "*:*")
        policy.deny("editor", "docs:delete")
        self.assertTrue(policy.allowed(["viewer"], "docs:read"))
        self.assertFalse(policy.allowed(["viewer"], "docs:write"))
        self.assertTrue(policy.allowed(["editor"], "docs:write"))
        self.assertFalse(policy.allowed(["editor", "admin"], "docs:delete"))
        self.assertTrue(policy.allowed(["admin"], "billing:refund"))


if __name__ == "__main__":
    unittest.main()
