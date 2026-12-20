"""Trusted KYAPay token issuers and their signing keys.

`iss` is attacker-supplied until the signature checks out, so keys are only ever
fetched for issuers on this list (draft-skyfire-oauth-using-kyapay-tokens:
resolving an untrusted `iss` would let a request trigger an outbound fetch to a
URL of the sender's choosing).
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt

SKYFIRE_PRODUCTION = "https://app.skyfire.xyz"
SKYFIRE_SANDBOX = "https://app-sandbox.skyfire.xyz"


@dataclass
class TrustedIssuer:
    issuer: str
    jwks_url: str
    env: str | None = None  # expected `env` claim, e.g. "production" or "sandbox"
    static_jwks: dict | None = None  # pinned keys instead of fetching (tests, conformance, air-gapped)
    ttl: float = 3600
    min_refresh_interval: float = 60
    _keys: dict[str, Any] = field(default_factory=dict, init=False, repr=False)
    _fetched_at: float = field(default=float("-inf"), init=False, repr=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    fetch_count: int = field(default=0, init=False)

    @classmethod
    def skyfire(cls) -> "TrustedIssuer":
        return cls(SKYFIRE_PRODUCTION, f"{SKYFIRE_PRODUCTION}/.well-known/jwks.json", env="production")

    @classmethod
    def skyfire_sandbox(cls) -> "TrustedIssuer":
        return cls(SKYFIRE_SANDBOX, f"{SKYFIRE_SANDBOX}/.well-known/jwks.json", env="sandbox")

    async def _fetch(self, client: httpx.AsyncClient | None) -> None:
        if self.static_jwks is not None:
            self._load(self.static_jwks)
            return
        own = client is None
        client = client or httpx.AsyncClient(timeout=10)
        try:
            resp = await client.get(self.jwks_url)
            resp.raise_for_status()
            data = resp.json()
        finally:
            if own:
                await client.aclose()
        self._load(data)

    def _load(self, data: dict) -> None:
        keys = {}
        for jwk in data.get("keys", []):
            if jwk.get("kty") == "EC" and jwk.get("kid"):
                keys[jwk["kid"]] = jwt.PyJWK.from_dict(jwk, algorithm="ES256").key
        self._keys = keys
        self._fetched_at = time.monotonic()
        self.fetch_count += 1

    async def key(self, kid: str | None, client: httpx.AsyncClient | None = None) -> Any | None:
        if not kid:
            return None
        if time.monotonic() - self._fetched_at > self.ttl:
            async with self._lock:
                if time.monotonic() - self._fetched_at > self.ttl:
                    await self._fetch(client)
        if kid not in self._keys and time.monotonic() - self._fetched_at >= self.min_refresh_interval:
            async with self._lock:
                if kid not in self._keys and time.monotonic() - self._fetched_at >= self.min_refresh_interval:
                    await self._fetch(client)
        return self._keys.get(kid)


class IssuerRegistry:
    def __init__(self, issuers: list[TrustedIssuer], http_client: httpx.AsyncClient | None = None):
        self._by_iss = {i.issuer: i for i in issuers}
        self.http_client = http_client

    @property
    def issuers(self) -> list[str]:
        return list(self._by_iss)

    def get(self, iss: str | None) -> TrustedIssuer | None:
        return self._by_iss.get(iss) if isinstance(iss, str) else None
