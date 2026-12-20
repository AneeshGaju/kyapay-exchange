"""The conformance kit run against this project's own authorization server, in-process,
plus a deliberately broken server to show the kit catches what it claims to."""

import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, Request

from conformance import DEFAULT_ISSUER, FAIL, MUST, PASS, SKIP, ConformanceIssuer, must_failures, run
from conformance.cli import main
from demo.world import AS_URL, CUSTOMERS, STORE_SCOPES, STORE_SERVICE_ID, STORE_URL, link_by_verified_email
from kyapay_exchange import IssuerRegistry, KyapayTokenExchange, TrustedIssuer
from kyapay_exchange.server import authorization_server_router

EMAIL = next(iter(CUSTOMERS))  # an email the demo AS links to an account


def our_server(issuer: ConformanceIssuer) -> FastAPI:
    trusted = TrustedIssuer(issuer.issuer, f"{issuer.issuer}/.well-known/jwks.json", env=issuer.env,
                            static_jwks=issuer.jwks())  # pinned: the AS never fetches the test issuer's keys
    exchange = KyapayTokenExchange(
        issuer=AS_URL, signing_key=ec.generate_private_key(ec.SECP256R1()), signing_kid="acme-as-1",
        trusted=IssuerRegistry([trusted]), resources={STORE_URL: STORE_SCOPES},
        link_account=link_by_verified_email, expected_audience=STORE_SERVICE_ID,
    )
    app = FastAPI()
    app.include_router(authorization_server_router(exchange))
    return app


@pytest.fixture
def issuer():
    return ConformanceIssuer.generate()


async def test_our_server_passes_every_check(issuer):
    results = await run(AS_URL, STORE_URL, issuer, EMAIL, audience=STORE_SERVICE_ID, app=our_server(issuer))
    assert len(results) >= 15
    for r in results:
        assert r.outcome.status != FAIL, f"{r.check.id}: {r.outcome.message}"
        if r.outcome.status == SKIP:
            assert r.outcome.message  # every skip says why
    assert next(r for r in results if r.check.id == "exchange-success").outcome.status == PASS


async def test_unlinked_email_fails_the_baseline_and_skips_declines(issuer):
    results = {r.check.id: r for r in await run(AS_URL, STORE_URL, issuer, "nobody@example.com",
                                                 audience=STORE_SERVICE_ID, app=our_server(issuer))}
    assert results["exchange-success"].outcome.status == FAIL
    assert "linked" in results["exchange-success"].outcome.message
    assert results["decline-forged-signature"].outcome.status == SKIP  # a decline would prove nothing


def accept_everything_server() -> FastAPI:
    """Advertises the profile without token-exchange and issues a token for any request."""
    app = FastAPI()

    @app.get("/.well-known/oauth-authorization-server")
    async def md():
        return {"issuer": AS_URL, "token_endpoint": f"{AS_URL}/token", "grant_types_supported": ["client_credentials"],
                "authorization_grant_profiles_supported": ["urn:ietf:params:oauth:grant-profile:kyapay"]}

    @app.post("/token")
    async def token(request: Request):
        return {"access_token": "x", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "Bearer"}

    return app


async def test_kit_catches_a_lax_server(issuer):
    results = await run(AS_URL, STORE_URL, issuer, EMAIL, app=accept_everything_server())
    failing = {r.check.id for r in must_failures(results)}
    assert {"metadata-grant-type", "exchange-no-store", "decline-untrusted-issuer", "decline-forged-signature",
            "decline-alg-confusion", "decline-expired"} <= failing
    assert all(r.check.level == MUST for r in must_failures(results))


def test_cli_keygen_and_run(tmp_path, capsys):
    key = tmp_path / "key.pem"
    assert main(["keygen", "--out", str(key)]) == 0
    jwks = json.loads(capsys.readouterr().out)
    issuer = ConformanceIssuer.load(key)
    assert jwks == issuer.jwks() and jwks["keys"][0]["kid"] == issuer.kid
    assert main(["keygen", "--out", str(key)]) == 2  # never overwrites a key

    argv = ["run", "--as-url", AS_URL, "--resource", STORE_URL, "--key", str(key), "--email", EMAIL,
            "--audience", STORE_SERVICE_ID]
    assert main(argv, app=our_server(issuer)) == 0
    table = capsys.readouterr().out
    assert "decline-forged-signature" in table and "0 failed" in table
    assert main(argv + ["--json"], app=accept_everything_server()) == 1
    assert any(r["result"] == "fail" for r in json.loads(capsys.readouterr().out))
    assert issuer.issuer == DEFAULT_ISSUER
