"""Token endpoint behaviour, one test per rule in draft-skyfire-oauth-kyapay-token-exchange-03."""

import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from demo.world import AS_URL, ISSUER, STORE_URL
from kyapay_exchange import GRANT_PROFILE_KYAPAY, GRANT_TYPE_TOKEN_EXCHANGE, TOKEN_TYPE_KYAPAY, direct_client_id


def form(token, **over):
    claims = jwt.decode(token, options={"verify_signature": False})
    f = {
        "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
        "client_id": direct_client_id(claims),
        "subject_token": token,
        "subject_token_type": TOKEN_TYPE_KYAPAY,
        "resource": STORE_URL,
        "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
    }
    f.update(over)
    return {k: v for k, v in f.items() if v is not None}


async def post(http, data):
    return await http.post(f"{AS_URL}/token", data=data)


async def test_metadata_advertises_kyapay_profile(world):
    _, _, http, _ = world
    md = (await http.get(f"{AS_URL}/.well-known/oauth-authorization-server")).json()
    assert GRANT_PROFILE_KYAPAY in md["authorization_grant_profiles_supported"]
    assert GRANT_TYPE_TOKEN_EXCHANGE in md["grant_types_supported"]  # MUST accompany the profile
    assert md["kyapay_issuers_supported"] == [ISSUER]
    assert md["token_endpoint_auth_methods_supported"] == ["none"]


async def test_successful_exchange(world):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint()))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["issued_token_type"] == "urn:ietf:params:oauth:token-type:access_token"
    assert body["token_type"] == "Bearer" and body["expires_in"] == 600
    assert r.headers["cache-control"] == "no-store"
    jwks = (await http.get(f"{AS_URL}/jwks.json")).json()
    key = jwt.PyJWK.from_dict(jwks["keys"][0], algorithm="ES256").key
    at = jwt.decode(body["access_token"], key, algorithms=["ES256"], audience=STORE_URL, issuer=AS_URL)
    assert at["sub"] == "cust_1042"
    assert at["act"]["sub"] == "7d889702-7b6a-46cb-9bdd-10e83d17b18d"
    assert at["client_id"].startswith("kyapay:https://issuer.test|https://issuer.test|")
    assert set(at["scope"].split()) == {"catalog:read", "cart:write", "orders:create"}


def test_direct_client_id_format():
    claims = {"iss": "https://app.skyfire.xyz", "ori": "https://app.skyfire.xyz",
              "apd": {"id": "a283ced5-95be-4abe-81aa-51552e8876ad"}, "aid": {"id": "7d889702-7b6a-46cb-9bdd-10e83d17b18d"}}
    # The exact example from the draft's "Direct KYAPay Token Exchange Method" section.
    assert direct_client_id(claims) == ("kyapay:https://app.skyfire.xyz|https://app.skyfire.xyz|"
                                        "a283ced5-95be-4abe-81aa-51552e8876ad|7d889702-7b6a-46cb-9bdd-10e83d17b18d")
    claims.pop("ori")
    assert direct_client_id(claims).count("|") == 3  # empty ori keeps four parts


@pytest.mark.parametrize("field,value,error", [
    ("grant_type", "client_credentials", "unsupported_grant_type"),
    ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt", "invalid_request"),
    ("resource", None, "invalid_request"),
    ("requested_token_type", "urn:ietf:params:oauth:token-type:id_token", "invalid_request"),
    ("actor_token", "x", "invalid_request"),
    ("resource", "https://elsewhere.example", "invalid_target"),
])
async def test_request_rules(world, field, value, error):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint(), **{field: value}))
    assert r.json()["error"] == error and r.status_code == 400


async def test_client_id_must_match_token(world):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint(), client_id="kyapay:https://issuer.test||x|y"))
    assert r.status_code == 401 and r.json()["error"] == "invalid_client"


async def test_client_secret_not_allowed(world):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint(), client_secret="s3cret"))
    assert r.json()["error"] == "invalid_client"


async def test_requires_form_encoding(world):
    issuer, _, http, _ = world
    r = await http.post(f"{AS_URL}/token", json=form(issuer.mint()))
    assert r.json()["error"] == "invalid_request"


async def test_untrusted_issuer_rejected_without_fetching_its_keys(world):
    issuer, exchange, http, _ = world
    before = exchange.trusted.get(ISSUER).fetch_count
    evil = issuer.mint(iss="https://evil.example", ori="https://evil.example")
    r = await post(http, form(evil))
    assert r.json()["error"] == "invalid_grant" and "not trusted" in r.json()["error_description"]
    assert exchange.trusted.get(ISSUER).fetch_count == before


async def test_forged_signature(world):
    issuer, _, http, _ = world
    forged = issuer.mint(key=ec.generate_private_key(ec.SECP256R1()))
    assert (await post(http, form(forged))).json()["error"] == "invalid_grant"


async def test_hs256_rejected(world):
    _, _, http, _ = world
    tok = jwt.encode({"iss": ISSUER}, "x" * 40, algorithm="HS256", headers={"typ": "kya+jwt"})
    assert (await post(http, form(tok, client_id="kyapay:x"))).json()["error"] == "invalid_grant"


async def test_pay_only_token_rejected(world):
    issuer, _, http, _ = world
    assert (await post(http, form(issuer.mint(typ="pay+jwt")))).json()["error"] == "invalid_grant"


async def test_kya_pay_token_accepted(world):
    issuer, _, http, _ = world
    assert (await post(http, form(issuer.mint(typ="kya-pay+jwt")))).status_code == 200


async def test_expired(world):
    issuer, _, http, _ = world
    tok = issuer.mint(iat=int(time.time()) - 900, exp=int(time.time()) - 600)
    r = await post(http, form(tok))
    assert "expired" in r.json()["error_description"]


async def test_wrong_audience(world):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint(aud=str(uuid.uuid4()))))
    assert "another service" in r.json()["error_description"]


async def test_wrong_environment(world):
    issuer, _, http, _ = world
    assert "environment" in (await post(http, form(issuer.mint(env="production")))).json()["error_description"]


@pytest.mark.parametrize("missing", ["hid", "apd", "aid"])
async def test_identity_parts_required(world, missing):
    issuer, _, http, _ = world
    tok = issuer.mint(**{missing: None})
    claims = jwt.decode(tok, options={"verify_signature": False})
    r = await post(http, form(tok, client_id=direct_client_id(claims)))
    assert r.json()["error"] == "invalid_grant" and missing in r.json()["error_description"]


async def test_unverified_human_needs_interaction(world):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint(verified=False)))
    assert r.status_code == 403 and r.json()["error"] == "interaction_required"


async def test_unlinked_person_needs_interaction(world):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint(email="stranger@example.com")))
    assert r.status_code == 403 and "link" in r.json()["error_description"]


async def test_scope_never_exceeds_agent_mission(world):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint(scope="catalog:read")))
    assert r.json()["scope"] == "catalog:read"


async def test_requested_scope_narrows(world):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint(), scope="cart:write"))
    assert r.json()["scope"] == "cart:write"


async def test_scope_outside_mission_refused(world):
    issuer, _, http, _ = world
    r = await post(http, form(issuer.mint(scope="catalog:read"), scope="orders:create"))
    assert r.json()["error"] == "invalid_scope"


async def test_repeated_parameter_rejected(world):
    issuer, _, http, _ = world
    f = form(issuer.mint())
    body = "&".join(f"{k}={v}" for k, v in f.items()) + "&resource=https://other.example"
    r = await http.post(f"{AS_URL}/token", content=body, headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.json()["error"] == "invalid_request"


async def test_jwks_fetched_once_for_many_exchanges(world):
    issuer, exchange, http, _ = world
    for _ in range(10):
        assert (await post(http, form(issuer.mint()))).status_code == 200
    assert exchange.trusted.get(ISSUER).fetch_count == 1
