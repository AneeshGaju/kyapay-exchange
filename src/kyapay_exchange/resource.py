"""Protected-resource side: RFC 9728 metadata and access-token checks.

This is ordinary OAuth. The point of KYAPay token exchange is that the store's
API does not change: it accepts access tokens from its authorization server and
can read `act` to see that an agent is acting for the customer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt
from fastapi import APIRouter, HTTPException, Request


@dataclass(frozen=True)
class AccessContext:
    customer_id: str
    scopes: frozenset[str]
    agent_id: str | None
    agent_name: str | None
    platform_name: str | None
    claims: dict = field(repr=False)

    @property
    def is_agentic(self) -> bool:
        return self.agent_id is not None


class ProtectedResource:
    def __init__(self, resource: str, authorization_servers: list[str], *, scopes: list[str], jwks: dict | None = None, http_client: httpx.AsyncClient | None = None, as_issuer: str | None = None):
        self.resource = resource
        self.authorization_servers = authorization_servers
        self.scopes = scopes
        self._jwks = jwks
        self.http_client = http_client
        self.as_issuer = as_issuer or authorization_servers[0]

    @property
    def metadata_url(self) -> str:
        return self.resource.rstrip("/") + "/.well-known/oauth-protected-resource"

    def metadata(self) -> dict:
        return {
            "resource": self.resource,
            "authorization_servers": self.authorization_servers,
            "scopes_supported": self.scopes,
            "bearer_methods_supported": ["header"],
        }

    def router(self) -> APIRouter:
        r = APIRouter()

        @r.get("/.well-known/oauth-protected-resource")
        async def prm():
            return self.metadata()

        return r

    def _challenge(self, error: str | None = None, scope: str | None = None) -> dict:
        parts = [f'resource_metadata="{self.metadata_url}"']
        if error:
            parts.insert(0, f'error="{error}"')
        if scope:
            parts.append(f'scope="{scope}"')
        return {"WWW-Authenticate": "Bearer " + ", ".join(parts)}

    async def _keys(self) -> dict:
        if self._jwks is None:
            client = self.http_client or httpx.AsyncClient(timeout=10)
            md = (await client.get(f"{self.as_issuer}/.well-known/oauth-authorization-server")).json()
            self._jwks = (await client.get(md["jwks_uri"])).json()
        return self._jwks

    def require(self, *scopes: str):
        async def dependency(request: Request) -> AccessContext:
            auth = request.headers.get("authorization", "")
            if not auth.lower().startswith("bearer "):
                raise HTTPException(401, "sign-in required", headers=self._challenge(scope=" ".join(scopes) or None))
            token = auth[7:].strip()
            try:
                kid = jwt.get_unverified_header(token).get("kid")
                jwk = next(k for k in (await self._keys())["keys"] if k.get("kid") == kid)
                claims = jwt.decode(token, jwt.PyJWK.from_dict(jwk, algorithm="ES256").key, algorithms=["ES256"], audience=self.resource, issuer=self.as_issuer)
            except (StopIteration, jwt.PyJWTError) as e:
                raise HTTPException(401, "invalid access token", headers=self._challenge("invalid_token")) from e
            granted = frozenset(claims.get("scope", "").split())
            missing = [s for s in scopes if s not in granted]
            if missing:
                raise HTTPException(403, f"missing scope: {' '.join(missing)}", headers=self._challenge("insufficient_scope", " ".join(scopes)))
            act = claims.get("act") or {}
            k = claims.get("kyapay") or {}
            return AccessContext(claims["sub"], granted, act.get("sub"), k.get("agent_name"), k.get("platform_name"), claims)

        return dependency
