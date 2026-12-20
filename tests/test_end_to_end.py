"""The whole story: an agent with a KYA token buys from a store it has never seen, with no login page."""

import pytest

from demo.world import STORE_URL
from kyapay_exchange.client import ExchangeDeclined, KyapayAgent


async def test_agent_checks_out_with_no_login_page(world):
    issuer, _, http, orders = world
    agent = KyapayAgent(issuer.mint(), http=http)
    first = await agent.request("POST", f"{STORE_URL}/cart", json={"sku": "tent-2p"})
    assert first.status_code == 200
    order = (await agent.request("POST", f"{STORE_URL}/checkout")).json()
    assert order["customer"] == "cust_1042" and order["session"] == "agentic"
    assert order["agent"] == "Maya's shopping agent" and order["total"] == 249.0
    assert any("supports KYAPay token exchange" in line for line in agent.log)


async def test_unlinked_person_is_refused_and_told_why(world):
    issuer, _, http, orders = world
    agent = KyapayAgent(issuer.mint(email="stranger@example.com"), http=http)
    with pytest.raises(ExchangeDeclined) as e:
        await agent.request("POST", f"{STORE_URL}/checkout")
    assert e.value.error == "interaction_required"
    assert orders == []


async def test_store_rejects_token_for_another_resource(world):
    issuer, _, http, _ = world
    r = await http.post(f"{STORE_URL}/checkout", headers={"authorization": "Bearer not-a-token"})
    assert r.status_code == 401 and "resource_metadata" in r.headers["www-authenticate"]
