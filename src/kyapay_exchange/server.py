"""FastAPI router for an authorization server that supports KYAPay token exchange.

    exchange = KyapayTokenExchange(...)
    app.include_router(authorization_server_router(exchange))
"""

from __future__ import annotations

import json
from typing import Any

import jwt
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .constants import GRANT_PROFILE_KYAPAY, GRANT_TYPE_TOKEN_EXCHANGE
from .errors import OAuthError, invalid_request
from .exchange import KyapayTokenExchange

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def authorization_server_metadata(exchange: KyapayTokenExchange, *, publish_issuers: bool = True, extra: dict | None = None) -> dict:
    """RFC 8414 metadata with the KYAPay grant profile (draft section "Authorization Server Metadata")."""
    md: dict[str, Any] = {
        "issuer": exchange.issuer,
        "token_endpoint": f"{exchange.issuer}/token",
        "jwks_uri": f"{exchange.issuer}/jwks.json",
        "grant_types_supported": [GRANT_TYPE_TOKEN_EXCHANGE],
        "token_endpoint_auth_methods_supported": ["none"],
        "authorization_grant_profiles_supported": [GRANT_PROFILE_KYAPAY],
        "scopes_supported": sorted({s for scopes in exchange.resources.values() for s in scopes}),
    }
    if publish_issuers:
        md["kyapay_issuers_supported"] = exchange.trusted.issuers
    md.update(extra or {})
    return md


def public_jwks(exchange: KyapayTokenExchange) -> dict:
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(exchange.signing_key.public_key()))
    jwk.update(kid=exchange.signing_kid, use="sig", alg="ES256")
    return {"keys": [jwk]}


def authorization_server_router(exchange: KyapayTokenExchange, *, publish_issuers: bool = True) -> APIRouter:
    router = APIRouter()

    @router.get("/.well-known/oauth-authorization-server")
    async def metadata():
        return authorization_server_metadata(exchange, publish_issuers=publish_issuers)

    @router.get("/jwks.json")
    async def jwks():
        return public_jwks(exchange)

    @router.post("/token")
    async def token(request: Request):
        ctype = request.headers.get("content-type", "")
        try:
            if not ctype.startswith("application/x-www-form-urlencoded"):
                raise invalid_request("the token endpoint takes application/x-www-form-urlencoded")
            form = await request.form()
            for k in form:
                if len(form.getlist(k)) > 1:
                    raise invalid_request(f"parameter {k} is repeated")
            result = await exchange.exchange({k: str(v) for k, v in form.items()})
        except OAuthError as e:
            headers = dict(NO_STORE)
            if e.status_code == 401:
                headers["WWW-Authenticate"] = 'Basic realm="token"'
            return JSONResponse(e.to_dict(), status_code=e.status_code, headers=headers)
        return JSONResponse(result.to_dict(), headers=NO_STORE)

    return router
