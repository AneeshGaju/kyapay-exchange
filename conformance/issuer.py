"""A stand-in KYAPay token issuer for conformance runs.

The authorization server under test is configured to trust this issuer with its
keys pinned (the JWKS printed by `python -m conformance keygen`), so no check
depends on a live Skyfire account. Tokens follow the shape of the example in
draft-skyfire-oauth-kyapay-token-exchange-03 section 8.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

DEFAULT_ISSUER = "https://conformance.kyapay.test"

KYA, KYA_PAY, PAY = "kya+jwt", "kya-pay+jwt", "pay+jwt"

AGENT_ID = "7d889702-7b6a-46cb-9bdd-10e83d17b18d"  # from the draft's example token
PLATFORM_ID = "a283ced5-95be-4abe-81aa-51552e8876ad"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@dataclass
class ConformanceIssuer:
    key: ec.EllipticCurvePrivateKey
    issuer: str = DEFAULT_ISSUER
    env: str = "sandbox"

    # ---- keys -------------------------------------------------------------

    @classmethod
    def generate(cls, **kw: Any) -> "ConformanceIssuer":
        return cls(ec.generate_private_key(ec.SECP256R1()), **kw)

    @classmethod
    def load(cls, path: str | os.PathLike, **kw: Any) -> "ConformanceIssuer":
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
            raise ValueError(f"{path} is not a P-256 (ES256) private key")
        return cls(key, **kw)

    def save(self, path: str | os.PathLike) -> None:
        pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrite a key
        with os.fdopen(fd, "wb") as f:
            f.write(pem)

    def _public_jwk(self) -> dict:
        return json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key()))

    @property
    def kid(self) -> str:
        """RFC 7638 JWK thumbprint, so the same key file always has the same kid."""
        jwk = self._public_jwk()
        canonical = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
        return b64url(hashlib.sha256(canonical.encode()).digest())

    def jwks(self) -> dict:
        return {"keys": [{**self._public_jwk(), "kid": self.kid, "use": "sig", "alg": "ES256"}]}

    def public_pem(self) -> bytes:
        return self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)

    # ---- tokens -----------------------------------------------------------

    def identity_claims(self, email: str) -> dict:
        return {
            "hid": {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{self.issuer}#{email}")), "email": email,
                    "verifier": self.issuer, "verified": True},
            "aid": {"id": AGENT_ID, "name": "KYAPay conformance agent"},
            "apd": {"id": PLATFORM_ID, "name": "KYAPay conformance kit", "verifier": self.issuer, "verified": True},
        }

    @staticmethod
    def payment_claims() -> dict:
        return {"amt": "1", "cur": "USD", "val": "1000000", "stp": "coin", "sti": {"type": "usdc"}}

    def claims(self, typ: str = KYA, *, email: str | None = None, audience: str | None = None,
               domain: str | None = None, scope: str | None = None, ttl: int = 300, **overrides: Any) -> dict:
        """Claims for a token of type `typ`. An override of None removes that claim."""
        now = int(time.time())
        c: dict[str, Any] = {"env": self.env, "ori": self.issuer, "tsi": audience, "tdm": domain}
        if typ in (KYA, KYA_PAY):
            if not email:
                raise ValueError("KYA and KYA-PAY tokens need the human principal's email")
            c.update(self.identity_claims(email), scope=scope)
        if typ in (PAY, KYA_PAY):
            c.update(self.payment_claims())
        c.update(iat=now, iss=self.issuer, jti=str(uuid.uuid4()), aud=audience,
                 sub=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{self.issuer}|{email}|{audience}")), exp=now + ttl)
        c.update(overrides)
        return {k: v for k, v in c.items() if v is not None}

    def mint(self, typ: str = KYA, *, key: ec.EllipticCurvePrivateKey | None = None, kid: str | None = None,
             **claim_args: Any) -> str:
        """Sign a token. Pass another `key` to forge a signature under this issuer's kid."""
        return jwt.encode(self.claims(typ, **claim_args), key or self.key, algorithm="ES256",
                          headers={"kid": kid or self.kid, "typ": typ})

    def mint_hs256_with_public_key(self, typ: str = KYA, **claim_args: Any) -> str:
        """Algorithm-confusion attack: HS256 keyed with this issuer's public key.
        A verifier that takes `alg` from the token and the key from the JWKS accepts it."""
        header = {"alg": "HS256", "kid": self.kid, "typ": typ}
        signing_input = ".".join(b64url(json.dumps(p, separators=(",", ":")).encode())
                                 for p in (header, self.claims(typ, **claim_args)))
        sig = hmac.new(self.public_pem(), signing_input.encode(), hashlib.sha256).digest()
        return f"{signing_input}.{b64url(sig)}"


def direct_client_id(claims: dict) -> str:
    """Direct-method client ID (TE-03 section 4), built independently of the server code under test."""
    return f"kyapay:{claims.get('iss', '')}|{claims.get('ori') or ''}|{(claims.get('apd') or {}).get('id', '')}|{(claims.get('aid') or {}).get('id', '')}"
