"""A self-contained world for the demo and tests: a stand-in KYAPay issuer,
Acme Outdoor's authorization server, and Acme Outdoor's store API.

The issuer here is a local ES256 key playing Skyfire's role. Nothing talks to
the real Skyfire; point `TrustedIssuer.skyfire_sandbox()` at the AS for that.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends, FastAPI
from pydantic import BaseModel

from kyapay_exchange import Account, IssuerRegistry, KyapayTokenExchange, Principal, TrustedIssuer
from kyapay_exchange.resource import AccessContext, ProtectedResource
from kyapay_exchange.server import authorization_server_router

ISSUER = "https://issuer.test"  # stands in for https://app-sandbox.skyfire.xyz
AS_URL = "https://auth.acme-outdoor.example"
STORE_URL = "https://api.acme-outdoor.example"
STORE_SERVICE_ID = "886eef79-4d90-4b8d-81f0-ce5c6c7dac13"  # the store's ID at the issuer (`aud`)
STORE_SCOPES = ("catalog:read", "cart:write", "orders:create")


class RoutingTransport(httpx.AsyncBaseTransport):
    """Send each request to an in-process ASGI app chosen by host."""

    def __init__(self, apps: dict[str, object]):
        self._apps = apps  # filled in after construction, read on each request
        self._t: dict[str, httpx.ASGITransport] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host not in self._t and host in self._apps:
            self._t[host] = httpx.ASGITransport(app=self._apps[host])
        t = self._t.get(host)
        if t is None:
            return httpx.Response(502, json={"error": f"no route to {host}"})
        return await t.handle_async_request(request)


@dataclass
class FakeIssuer:
    issuer: str = ISSUER
    kid: str = "BEDD-0"
    key: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(ec.SECP256R1()))

    def jwks(self) -> dict:
        jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key()))
        jwk.update(kid=self.kid, use="sig", alg="ES256")
        return {"keys": [jwk]}

    def app(self) -> FastAPI:
        app = FastAPI()
        app.get("/.well-known/jwks.json")(lambda: self.jwks())
        return app

    def mint(self, email: str = "maya@example.com", *, verified: bool = True, typ: str = "kya+jwt",
             scope: str | None = "catalog:read cart:write orders:create", ttl: int = 300,
             agent: str = "Maya's shopping agent", platform: str = "Acme Agents Inc.", key=None, kid=None,
             **overrides) -> str:
        now = int(time.time())
        claims = {
            "env": "sandbox",
            "ori": self.issuer,
            "tsi": STORE_SERVICE_ID,
            "hid": {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, email)), "email": email, "verifier": self.issuer, "verified": verified},
            "aid": {"id": "7d889702-7b6a-46cb-9bdd-10e83d17b18d", "name": agent},
            "apd": {"id": "a283ced5-95be-4abe-81aa-51552e8876ad", "name": platform, "verified": True},
            "scope": scope,
            "iat": now,
            "iss": self.issuer,
            "jti": str(uuid.uuid4()),
            "aud": STORE_SERVICE_ID,
            "sub": "8fa1438f-8dd0-4e91-abb8-888cdbeb6d5d",
            "exp": now + ttl,
        }
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, key or self.key, algorithm="ES256", headers={"kid": kid or self.kid, "typ": typ})


CUSTOMERS = {"maya@example.com": "cust_1042"}  # Acme's existing accounts, keyed by verified email


async def link_by_verified_email(principal: Principal, resource: str) -> Account | None:
    """Example policy: link the agent to the customer's existing account only when the
    issuer verified the human's email. A real store might also auto-create an account."""
    cid = CUSTOMERS.get((principal.email or "").lower())
    return Account(cid) if cid and principal.email_verified else None


class CartItem(BaseModel):
    sku: str
    qty: int = 1


PRODUCTS = {
    "tent-2p": {"name": "Ridgeline 2-person tent", "price": 249.00},
    "bag-20f": {"name": "Summit 20F sleeping bag", "price": 179.00},
}


def build_world():
    issuer = FakeIssuer()
    apps: dict[str, object] = {}
    transport = RoutingTransport(apps)
    http = httpx.AsyncClient(transport=transport)

    exchange = KyapayTokenExchange(
        issuer=AS_URL,
        signing_key=ec.generate_private_key(ec.SECP256R1()),
        signing_kid="acme-as-1",
        trusted=IssuerRegistry([TrustedIssuer(ISSUER, f"{ISSUER}/.well-known/jwks.json", env="sandbox")], http_client=http),
        resources={STORE_URL: STORE_SCOPES},
        link_account=link_by_verified_email,
        expected_audience=STORE_SERVICE_ID,
    )
    auth_app = FastAPI(title="Acme Outdoor authorization server")
    auth_app.include_router(authorization_server_router(exchange))

    resource = ProtectedResource(STORE_URL, [AS_URL], scopes=list(STORE_SCOPES), http_client=http)
    store = FastAPI(title="Acme Outdoor store API")
    store.include_router(resource.router())
    carts: dict[str, list] = {}
    orders: list[dict] = []

    @store.get("/products")
    async def products():
        return PRODUCTS

    @store.post("/cart")
    async def add_to_cart(item: CartItem, who: AccessContext = Depends(resource.require("cart:write"))):
        carts.setdefault(who.customer_id, []).append(item.model_dump())
        return {"cart": carts[who.customer_id]}

    @store.post("/checkout")
    async def checkout(who: AccessContext = Depends(resource.require("orders:create"))):
        items = carts.pop(who.customer_id, [])
        total = sum(PRODUCTS[i["sku"]]["price"] * i["qty"] for i in items)
        order = {
            "order_id": f"ord_{len(orders) + 5001}",
            "customer": who.customer_id,
            "total": round(total, 2),
            "session": "agentic" if who.is_agentic else "human",
            "agent": who.agent_name,
            "agent_platform": who.platform_name,
        }
        orders.append(order)
        return order

    apps.update({"issuer.test": issuer.app(), "auth.acme-outdoor.example": auth_app, "api.acme-outdoor.example": store})
    return issuer, exchange, http, orders
