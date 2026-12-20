# kyapay-exchange: agent login for any OAuth site

An open-source implementation of **KYAPay Token Exchange** ([draft-skyfire-oauth-kyapay-token-exchange-03](https://github.com/skyfire-xyz/draft-skyfire-oauth-kyapay-token-exchange)). An AI agent holding a Skyfire KYA token gets a normal OAuth access token from a site's own authorization server, and uses the site's existing API with no login page. The site's API doesn't change.

```
agent ─▶ store API: 401 + resource metadata (RFC 9728)
agent ─▶ authorization server metadata: supports the KYAPay grant profile? (RFC 8414)
agent ─▶ POST /token: KYA token ─▶ access token for the customer, with the agent in `act` (RFC 8693)
agent ─▶ store API with Bearer token ─▶ order placed, marked as an agentic session
```

## 60-second demo
```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python demo/run_demo.py
```
An agent buys a tent from a store it has never seen. A stranger's agent is refused with a standard OAuth error saying the person needs to link an account once, and a forged token is rejected. Transcript: [demo/TRANSCRIPT.md](demo/TRANSCRIPT.md).

## Add it to your authorization server
```python
from kyapay_exchange import KyapayTokenExchange, IssuerRegistry, TrustedIssuer, Account
from kyapay_exchange.server import authorization_server_router

async def link_account(principal, resource):
    # Your policy: match the verified email to an existing customer, or create one.
    customer = await customers.by_verified_email(principal.email) if principal.email_verified else None
    return Account(customer.id) if customer else None

exchange = KyapayTokenExchange(
    issuer="https://auth.example.com",
    signing_key=private_key, signing_kid="as-1",
    trusted=IssuerRegistry([TrustedIssuer.skyfire()]),
    resources={"https://api.example.com": ("catalog:read", "cart:write", "orders:create")},
    link_account=link_account,
    expected_audience=YOUR_SKYFIRE_SERVICE_ID,
)
app.include_router(authorization_server_router(exchange))
```
The store side is ordinary OAuth: `kyapay_exchange.resource.ProtectedResource` publishes RFC 9728 metadata and checks bearer tokens. Agents can use `kyapay_exchange.client.KyapayAgent`, which handles discovery, exchange and retry.

## What it enforces
Direct-method Client ID built from the token and matched exactly; `subject_token_type`, `resource`, `requested_token_type` and no `actor_token`; client auth `none`; trusted issuers only, checked before any key fetch; ES256 only; expiry, age, audience and environment; `hid.id`, `apd.id` and `aid.id` present; verified human; granted scope never exceeds the agent's mission (`scope` in the KYA token); RFC 6749 error format with `no-store`.

## Conformance kit
`python -m conformance run --as-url ... --resource ... --key key.pem --email ...` runs 18 checks (11 MUST, 7 SHOULD) against any authorization server. See [conformance/README.md](conformance/README.md). Gaps found in the draft while writing it: [SPEC_FEEDBACK.md](SPEC_FEEDBACK.md).

## Status
37 tests pass. Tested in-process with a local key standing in for Skyfire as issuer. Not yet run against live Skyfire sandbox tokens. Covers the direct method only, not CIMD.
