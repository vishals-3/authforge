"""Bench: token issue/verify, full PKCE flow, policy evaluation."""
import base64
import hashlib
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from authforge import (  # noqa: E402
    AuthServer, Client, Keyring, PolicyEngine, User, hash_password,
)


def main(n: int = 20000) -> None:
    server = AuthServer("https://auth.example.com", Keyring("k1", b"bench-key"))
    server.register_user(User("u1", "vishal", hash_password("pw", 1_000),
                              roles=("admin",)))
    server.register_client(Client(
        "mobile", redirect_uris=("myapp://callback",),
        scopes=frozenset({"openid", "docs:read"})))
    verifier = "a" * 43
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

    start = time.perf_counter()
    tokens = None
    for _ in range(n):
        code = server.authorize("mobile", "myapp://callback", "u1",
                                scope="openid docs:read",
                                code_challenge=challenge,
                                code_challenge_method="S256")
        tokens = server.token("authorization_code", code=code,
                              client_id="mobile",
                              redirect_uri="myapp://callback",
                              code_verifier=verifier)
    elapsed = time.perf_counter() - start
    print(f"pkce code flow (authorize+token): {n / elapsed:,.0f} flows/s")

    start = time.perf_counter()
    for _ in range(n):
        server.verify_access(tokens["access_token"], audience="mobile")
    elapsed = time.perf_counter() - start
    print(f"jwt verify: {n / elapsed:,.0f} verifies/s")

    policy = PolicyEngine()
    policy.grant("editor", "docs:*", "comments:read")
    policy.deny("editor", "docs:delete")
    start = time.perf_counter()
    for _ in range(n):
        policy.allowed(["editor", "viewer"], "docs:write")
    elapsed = time.perf_counter() - start
    print(f"policy eval: {n / elapsed:,.0f} evals/s")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 20000)
