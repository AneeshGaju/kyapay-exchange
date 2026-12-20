# KYAPay token exchange conformance kit

Checks whether **your** OAuth authorization server (AS) supports KYAPay token exchange as
[draft-skyfire-oauth-kyapay-token-exchange-03](https://github.com/skyfire-xyz/draft-skyfire-oauth-kyapay-token-exchange)
describes it: an agent posts a KYA token to your token endpoint (RFC 8693) and gets an
access token for a resource. The kit plays the KYAPay token issuer with a local ES256 key,
so you need no Skyfire account.

Requires Python 3.10+ with `httpx` and `pyjwt[crypto]`. Run from the repository root.

## 1. Create the test issuer key

```
python -m conformance keygen --out kyapay-conformance.pem
```

This prints a JWKS. Keep the PEM file; the run uses it to sign test tokens.

## 2. Configure your AS (test tenant)

- Trust the KYAPay issuer `https://conformance.kyapay.test` (or any ID you choose and pass as
  `--issuer`), with the printed JWKS **pinned**. The issuer ID does not resolve, so nothing is fetched.
- Accept `env` = `sandbox` (or pass `--env`), and, if you check `aud`, note your service ID (`--audience`).
- Allow exchanges for one test resource URL (`--resource`).
- Link one test account to a verified email (`--email`). Test tokens assert that email with
  `hid.verified: true`.

## 3. Run

```
python -m conformance run \
  --as-url https://auth.example.com \
  --resource https://api.example.com \
  --key kyapay-conformance.pem \
  --email kyapay-test@example.com \
  [--audience SERVICE_ID] [--scope "read write"] [--json]
```

You get one row per check: id, the section it tests, MUST or SHOULD, PASS/FAIL/SKIP, and a
message. The exit code is 1 if any MUST check fails, so it can gate CI.

## What is checked (18 checks)

| Area | Checks |
|---|---|
| Metadata (TE-03 §6, RFC 8414) | grant profile advertised; `issuer` matches; profile implies token-exchange in `grant_types_supported`; `kyapay_issuers_supported` implies the profile |
| Valid exchange (TE-03 §4, RFC 8693 §2.2.1) | `access_token`, `issued_token_type`, `token_type` returned; `Cache-Control: no-store` |
| Declines | wrong `subject_token_type`; no `resource`; `actor_token`; non-access `requested_token_type`; `client_id` for another agent; untrusted issuer; forged signature; HS256 keyed with the public key; expired token; PAY token |
| Errors (RFC 6749 §5.2) | JSON body with an `error` code; `no-store` on errors |

TE-03 is the exchange draft; KYAPay-Token is draft-skyfire-oauth-kyapay-token. A check is MUST
where a MUST or REQUIRED in those drafts or their RFCs applies. Declines of requests that depart
from the request the draft describes are SHOULD, because -03 does not say what an AS does with them.
Decline checks run only after a valid exchange succeeds; otherwise they are skipped.

## Scope, honestly

- Covers the **direct method** of draft -03 only. The CIMD method (`client_id` is a Client ID
  Metadata Document URL, often with `private_key_jwt`) is not tested.
- Black-box: it cannot see whether your AS fetches keys for an untrusted `iss`, only that it declines.
- Does not test account linking policy, scopes beyond what you pass, DPoP, or live Skyfire tokens.

## In-process use (Python)

```python
from conformance import ConformanceIssuer, run
results = await run(as_url, resource, ConformanceIssuer.load("key.pem"), email, app=my_asgi_app)
```

`tests/test_conformance_selfcheck.py` runs the kit against this repository's own AS this way.
