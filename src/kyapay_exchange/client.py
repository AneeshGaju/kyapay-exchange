"""Agent side: turn a KYA token into access at any site that supports KYAPay token exchange.

    agent = KyapayAgent(kya_token)
    resp = await agent.request("POST", "https://store.example/checkout", json={...})

On a 401 with `resource_metadata` (RFC 9728), the agent discovers the
authorization server (RFC 8414), checks it supports the KYAPay grant profile and
the token's issuer, exchanges the KYA token (RFC 8693), caches the access token
per resource, and retries once.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

import httpx
import jwt

from .constants import GRANT_PROFILE_KYAPAY, GRANT_TYPE_TOKEN_EXCHANGE, TOKEN_TYPE_ACCESS_TOKEN, TOKEN_TYPE_KYAPAY
from .exchange import direct_client_id


class ExchangeDeclined(Exception):
    def __init__(self, status: int, error: str, description: str):
        super().__init__(f"{error}: {description}")
        self.status, self.error, self.description = status, error, description


@dataclass
class KyapayAgent:
    kya_token: str
    http: httpx.AsyncClient = field(default_factory=lambda: httpx.AsyncClient(timeout=15))
    log: list[str] = field(default_factory=list)
    _tokens: dict[str, tuple[str, float]] = field(default_factory=dict)

    def _say(self, msg: str) -> None:
        self.log.append(msg)

    async def request(self, method: str, url: str, **kw) -> httpx.Response:
        resp = await self.http.request(method, url, headers=self._auth_for(url), **kw)
        if resp.status_code != 401:
            return resp
        challenge = resp.headers.get("www-authenticate", "")
        m = re.search(r'resource_metadata="([^"]+)"', challenge)
        if not m:
            return resp
        self._say(f"401 from {url}: the site points to its metadata at {m.group(1)}")
        access = await self.access_token_for(m.group(1))
        headers = {**kw.pop("headers", {}), "authorization": f"Bearer {access}"}
        return await self.http.request(method, url, headers=headers, **kw)

    def _auth_for(self, url: str) -> dict:
        for resource, (tok, exp) in self._tokens.items():
            if url.startswith(resource.rstrip("/")) and exp > time.time() + 30:
                return {"authorization": f"Bearer {tok}"}
        return {}

    async def access_token_for(self, resource_metadata_url: str, scope: str | None = None) -> str:
        prm = (await self.http.get(resource_metadata_url)).json()
        resource = prm["resource"]
        claims = jwt.decode(self.kya_token, options={"verify_signature": False})
        for as_issuer in prm.get("authorization_servers", []):
            md = (await self.http.get(f"{as_issuer.rstrip('/')}/.well-known/oauth-authorization-server")).json()
            if GRANT_PROFILE_KYAPAY not in md.get("authorization_grant_profiles_supported", []):
                self._say(f"{as_issuer} does not support KYAPay token exchange; skipping")
                continue
            issuers = md.get("kyapay_issuers_supported")
            if issuers is not None and claims.get("iss") not in issuers:
                self._say(f"{as_issuer} does not list {claims.get('iss')} as a trusted issuer; skipping")
                continue
            self._say(f"{as_issuer} supports KYAPay token exchange; exchanging the KYA token for {resource}")
            form = {
                "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
                "client_id": direct_client_id(claims),
                "subject_token": self.kya_token,
                "subject_token_type": TOKEN_TYPE_KYAPAY,
                "resource": resource,
                "requested_token_type": TOKEN_TYPE_ACCESS_TOKEN,
            }
            if scope:
                form["scope"] = scope
            r = await self.http.post(md["token_endpoint"], data=form)
            body = r.json()
            if r.status_code != 200:
                self._say(f"declined: {body.get('error')}: {body.get('error_description')}")
                raise ExchangeDeclined(r.status_code, body.get("error", ""), body.get("error_description", ""))
            self._tokens[resource] = (body["access_token"], time.time() + body.get("expires_in", 300))
            self._say(f"got an access token, scope '{body.get('scope')}', valid {body.get('expires_in')}s")
            return body["access_token"]
        raise ExchangeDeclined(0, "no_supported_authorization_server", "no listed authorization server accepts this KYA token")
