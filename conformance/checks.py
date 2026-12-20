"""Conformance checks for KYAPay token exchange (draft-skyfire-oauth-kyapay-token-exchange-03, direct method).

Each check is a small async function that takes a Context and returns an Outcome.
Levels: MUST where a MUST or REQUIRED in the draft, or in a document it builds on,
applies to the authorization server. SHOULD where -03 describes the request but does
not say what the server does with a request that departs from it (see README).

Section labels:  TE-03 = draft-skyfire-oauth-kyapay-token-exchange-03,
                 KYAPay-Token = draft-skyfire-oauth-kyapay-token.
"""

from __future__ import annotations

import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Awaitable, Callable

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from .issuer import KYA, PAY, ConformanceIssuer, direct_client_id

GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
TOKEN_TYPE_KYAPAY = "urn:ietf:params:oauth:token-type:kyapay"
TOKEN_TYPE_ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"
GRANT_PROFILE_KYAPAY = "urn:ietf:params:oauth:grant-profile:kyapay"

MUST, SHOULD = "MUST", "SHOULD"
PASS, FAIL, SKIP = "pass", "fail", "skip"


@dataclass(frozen=True)
class Outcome:
    status: str
    message: str


def passed(msg: str) -> Outcome:
    return Outcome(PASS, msg)


def failed(msg: str) -> Outcome:
    return Outcome(FAIL, msg)


class Skip(Exception):
    """Raised by a check (or a helper it calls) when the check cannot be judged."""


@dataclass(frozen=True)
class Check:
    id: str
    section: str
    level: str
    title: str
    fn: Callable[["Context"], Awaitable[Outcome]] = field(repr=False)


@dataclass(frozen=True)
class Result:
    check: Check
    outcome: Outcome

    def to_dict(self) -> dict:
        c = self.check
        return {"id": c.id, "title": c.title, "section": c.section, "level": c.level,
                "result": self.outcome.status, "message": self.outcome.message}


def metadata_url(issuer: str) -> str:
    """RFC 8414 section 3.1: the well-known segment goes between the host and any issuer path."""
    u = httpx.URL(issuer)
    return str(u.copy_with(path="/.well-known/oauth-authorization-server" + u.path.rstrip("/"), query=None, fragment=None))


@dataclass
class Context:
    http: httpx.AsyncClient
    as_url: str  # the authorization server's issuer identifier
    resource: str  # a resource (RFC 8707) the AS issues tokens for
    issuer: ConformanceIssuer  # trusted by the AS, keys pinned
    email: str  # verified email the AS links to a test account
    audience: str | None = None  # the AS's service ID at the issuer (KYA `aud` / `tsi`)
    scope: str | None = None  # the agent's mission scope in the KYA token
    baseline_ok: bool = False  # a valid exchange succeeded; declines only mean something after that
    success: httpx.Response | None = None
    declines: list[tuple[str, httpx.Response]] = field(default_factory=list)
    _md: dict | None = None
    md_error: str | None = None

    async def load_metadata(self) -> dict:
        if self._md is None and self.md_error is None:
            url = metadata_url(self.as_url)
            try:
                r = await self.http.get(url)
                body = r.json() if r.status_code == 200 else None
                if isinstance(body, dict):
                    self._md = body
                else:
                    self.md_error = f"GET {url} returned HTTP {r.status_code}, not a JSON object"
            except (httpx.HTTPError, ValueError) as e:
                self.md_error = f"GET {url} failed: {e}"
        if self._md is None:
            raise Skip("no authorization server metadata (see metadata-profile)")
        return self._md

    def claim_args(self) -> dict:
        return {"email": self.email, "audience": self.audience, "scope": self.scope,
                "domain": httpx.URL(self.resource).host}

    def mint(self, typ: str = KYA, **over) -> str:
        return self.issuer.mint(typ, **{**self.claim_args(), **over})

    async def exchange(self, token: str, **form_over: str | None) -> httpx.Response:
        """POST a direct-method token exchange (TE-03 section 4). A None override drops that parameter."""
        endpoint = (await self.load_metadata()).get("token_endpoint")
        if not isinstance(endpoint, str):
            raise Skip("metadata has no token_endpoint")
        claims = jwt.decode(token, options={"verify_signature": False})
        form = {
            "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
            "client_id": direct_client_id(claims),
            "subject_token": token,
            "subject_token_type": TOKEN_TYPE_KYAPAY,
            "resource": self.resource,
            "requested_token_type": TOKEN_TYPE_ACCESS_TOKEN,
            **form_over,
        }
        return await self.http.post(endpoint, data={k: v for k, v in form.items() if v is not None})


CHECKS: list[Check] = []


def check(id: str, section: str, level: str, title: str):
    def register(fn):
        CHECKS.append(Check(id, section, level, title, fn))
        return fn
    return register


def describe(r: httpx.Response) -> str:
    try:
        body = r.json()
        return f"HTTP {r.status_code} {body.get('error', '?')}: {body.get('error_description', '')}".rstrip(": ")
    except (ValueError, AttributeError):
        return f"HTTP {r.status_code} {r.text[:80]!r}"


def has_no_store(r: httpx.Response) -> bool:
    return "no-store" in [d.strip().lower() for d in r.headers.get("cache-control", "").split(",")]


# ---- metadata (RFC 8414) ----------------------------------------------------

@check("metadata-profile", "TE-03 §6", MUST, "metadata advertises the KYAPay grant profile")
async def metadata_profile(ctx: Context) -> Outcome:
    try:
        md = await ctx.load_metadata()
    except Skip:
        return failed(ctx.md_error or "no authorization server metadata")
    profiles = md.get("authorization_grant_profiles_supported")
    if not isinstance(profiles, list) or GRANT_PROFILE_KYAPAY not in profiles:
        return failed(f"authorization_grant_profiles_supported lacks {GRANT_PROFILE_KYAPAY} (got {profiles!r})")
    return passed("authorization_grant_profiles_supported includes the KYAPay profile")


@check("metadata-issuer", "RFC 8414 §3.3", MUST, "metadata issuer matches the AS URL")
async def metadata_issuer(ctx: Context) -> Outcome:
    got = (await ctx.load_metadata()).get("issuer")
    return passed("issuer matches") if got == ctx.as_url else failed(f"issuer is {got!r}, expected {ctx.as_url!r}")


@check("metadata-grant-type", "TE-03 §6", MUST, "profile implies token-exchange in grant_types_supported")
async def metadata_grant_type(ctx: Context) -> Outcome:
    md = await ctx.load_metadata()
    if GRANT_PROFILE_KYAPAY not in (md.get("authorization_grant_profiles_supported") or []):
        raise Skip("the KYAPay profile is not advertised")
    if GRANT_TYPE_TOKEN_EXCHANGE not in (md.get("grant_types_supported") or []):
        return failed(f"grant_types_supported lacks {GRANT_TYPE_TOKEN_EXCHANGE}")
    return passed("grant_types_supported includes token-exchange")


@check("metadata-issuers-list", "TE-03 §6", MUST, "kyapay_issuers_supported implies the profile")
async def metadata_issuers_list(ctx: Context) -> Outcome:
    md = await ctx.load_metadata()
    if "kyapay_issuers_supported" not in md:
        raise Skip("kyapay_issuers_supported not published (OPTIONAL)")
    issuers = md["kyapay_issuers_supported"]
    if not isinstance(issuers, list) or not all(isinstance(i, str) for i in issuers):
        return failed("kyapay_issuers_supported is not a JSON array of strings")
    if GRANT_PROFILE_KYAPAY not in (md.get("authorization_grant_profiles_supported") or []):
        return failed("kyapay_issuers_supported is published but the KYAPay profile is not")
    listed = "lists" if ctx.issuer.issuer in issuers else "does not list (allowed)"
    return passed(f"{len(issuers)} issuer(s); {listed} the conformance issuer")


# ---- a valid exchange (RFC 8693) --------------------------------------------

@check("exchange-success", "TE-03 §4, RFC 8693 §2.2.1", MUST, "valid KYA token is exchanged for an access token")
async def exchange_success(ctx: Context) -> Outcome:
    r = ctx.success = await ctx.exchange(ctx.mint())
    if r.status_code != 200:
        hint = f" (is {ctx.email} linked to a test account?)" if "interaction_required" in r.text else ""
        return failed(describe(r) + hint)
    body = r.json()
    missing = [f for f in ("access_token", "issued_token_type", "token_type") if not isinstance(body.get(f), str) or not body[f]]
    if missing:
        return failed(f"response lacks {', '.join(missing)}")
    if body["issued_token_type"] != TOKEN_TYPE_ACCESS_TOKEN:
        return failed(f"issued_token_type is {body['issued_token_type']!r}, but access_token was requested")
    if body["token_type"].lower() not in ("bearer", "dpop"):
        return failed(f"token_type {body['token_type']!r} is not Bearer or DPoP")
    ctx.baseline_ok = True
    return passed(f"{body['token_type']} access token, expires_in {body.get('expires_in', '-')}, scope {body.get('scope', '-')!r}")


@check("exchange-no-store", "RFC 6749 §5.1", MUST, "token response is not cacheable")
async def exchange_no_store(ctx: Context) -> Outcome:
    if not ctx.baseline_ok or ctx.success is None:
        raise Skip("no successful exchange to inspect")
    if not has_no_store(ctx.success):
        return failed(f"Cache-Control is {ctx.success.headers.get('cache-control')!r}, needs no-store")
    return passed("Cache-Control: no-store")


# ---- declines -----------------------------------------------------------------

async def expect_decline(ctx: Context, label: str, token: str, **form_over: str | None) -> Outcome:
    if not ctx.baseline_ok:
        raise Skip("a valid exchange did not succeed, so a decline here would prove nothing")
    r = await ctx.exchange(token, **form_over)
    if r.is_success:
        return failed(f"accepted (HTTP {r.status_code}); expected a decline")
    ctx.declines.append((label, r))
    if not 400 <= r.status_code < 500:
        return failed(f"{describe(r)}; a decline is a 4xx error, not a server error")
    return passed(describe(r))


@check("decline-subject-token-type", "TE-03 §4", SHOULD, "KYA token under another subject_token_type")
async def decline_subject_token_type(ctx: Context) -> Outcome:
    return await expect_decline(ctx, "subject_token_type", ctx.mint(), subject_token_type="urn:ietf:params:oauth:token-type:jwt")


@check("decline-missing-resource", "TE-03 §4, RFC 8707", SHOULD, "request without resource")
async def decline_missing_resource(ctx: Context) -> Outcome:
    return await expect_decline(ctx, "no resource", ctx.mint(), resource=None)


@check("decline-actor-token", "TE-03 §4", SHOULD, "request with actor_token")
async def decline_actor_token(ctx: Context) -> Outcome:
    actor = ctx.mint()
    return await expect_decline(ctx, "actor_token", ctx.mint(), actor_token=actor, actor_token_type=TOKEN_TYPE_KYAPAY)


@check("decline-requested-token-type", "TE-03 §4", SHOULD, "requested_token_type other than access_token")
async def decline_requested_token_type(ctx: Context) -> Outcome:
    return await expect_decline(ctx, "requested_token_type", ctx.mint(),
                                requested_token_type="urn:ietf:params:oauth:token-type:id_token")


@check("decline-client-id-mismatch", "TE-03 §4", SHOULD, "client_id names another agent than the token")
async def decline_client_id_mismatch(ctx: Context) -> Outcome:
    token = ctx.mint()
    claims = jwt.decode(token, options={"verify_signature": False})
    other_agent = direct_client_id({**claims, "aid": {"id": str(uuid.uuid4())}})
    return await expect_decline(ctx, "client_id mismatch", token, client_id=other_agent)


@check("decline-untrusted-issuer", "KYAPay-Token §4.1", MUST, "token from an issuer the AS does not trust")
async def decline_untrusted_issuer(ctx: Context) -> Outcome:
    stranger = ConformanceIssuer.generate(issuer="https://untrusted.kyapay.test", env=ctx.issuer.env)
    return await expect_decline(ctx, "untrusted issuer", stranger.mint(KYA, **ctx.claim_args()))


@check("decline-forged-signature", "KYAPay-Token §4.1.2", MUST, "token signed by the wrong key")
async def decline_forged_signature(ctx: Context) -> Outcome:
    return await expect_decline(ctx, "forged signature", ctx.mint(key=ec.generate_private_key(ec.SECP256R1())))


@check("decline-alg-confusion", "KYAPay-Token §4.1.1", MUST, "HS256 token keyed with the issuer's public key")
async def decline_alg_confusion(ctx: Context) -> Outcome:
    return await expect_decline(ctx, "HS256", ctx.issuer.mint_hs256_with_public_key(KYA, **ctx.claim_args()))


@check("decline-expired", "KYAPay-Token §4.1.2", MUST, "token that expired 10 minutes ago")
async def decline_expired(ctx: Context) -> Outcome:
    now = int(time.time())
    return await expect_decline(ctx, "expired", ctx.mint(iat=now - 900, exp=now - 600))


@check("decline-pay-token", "TE-03 §3, KYAPay-Token §4.1.1", SHOULD, "PAY token (typ pay+jwt) with identity claims")
async def decline_pay_token(ctx: Context) -> Outcome:
    # Carries hid/apd/aid so only `typ` tells it apart from a KYA token.
    return await expect_decline(ctx, "PAY token", ctx.mint(PAY, **ctx.issuer.identity_claims(ctx.email)))


# ---- error responses (RFC 6749 section 5.2, via RFC 8693 section 2.2.2) --------

def _error_problem(r: httpx.Response) -> str | None:
    if not r.headers.get("content-type", "").lower().startswith("application/json"):
        return f"Content-Type {r.headers.get('content-type')!r}"
    try:
        body = r.json()
    except ValueError:
        return "body is not JSON"
    err = body.get("error") if isinstance(body, dict) else None
    if not isinstance(err, str) or not err or not all(0x20 <= ord(c) <= 0x7E and c not in '"\\' for c in err):
        return f"no valid error field ({str(body)[:60]})"
    return None


@check("errors-format", "RFC 6749 §5.2, RFC 8693 §2.2.2", MUST, "declines are JSON with an error code")
async def errors_format(ctx: Context) -> Outcome:
    if not ctx.declines:
        raise Skip("no declines were observed")
    problems = [f"{label}: {p}" for label, r in ctx.declines if (p := _error_problem(r))]
    if problems:
        return failed("; ".join(problems))
    codes = Counter(r.json()["error"] for _, r in ctx.declines)
    return passed(", ".join(f"{code} x{n}" for code, n in codes.most_common()))


@check("errors-no-store", "RFC 6749 §5.2", SHOULD, "error responses are not cacheable")
async def errors_no_store(ctx: Context) -> Outcome:
    if not ctx.declines:
        raise Skip("no declines were observed")
    cacheable = [label for label, r in ctx.declines if not has_no_store(r)]
    if cacheable:
        return failed(f"no Cache-Control: no-store on: {', '.join(cacheable)}")
    return passed(f"all {len(ctx.declines)} declines carry Cache-Control: no-store")


# ---- runner -------------------------------------------------------------------

async def run_checks(ctx: Context, checks: list[Check] | None = None) -> list[Result]:
    results = []
    for c in checks if checks is not None else CHECKS:
        try:
            outcome = await c.fn(ctx)
        except Skip as e:
            outcome = Outcome(SKIP, str(e))
        except httpx.HTTPError as e:
            outcome = failed(f"HTTP error: {e!r}")
        except Exception as e:  # a check must never take the run down
            outcome = failed(f"{type(e).__name__}: {e}")
        results.append(Result(c, outcome))
    return results
