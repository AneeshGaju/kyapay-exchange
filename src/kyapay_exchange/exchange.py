"""KYAPay Token Exchange (draft-skyfire-oauth-kyapay-token-exchange-03).

An authorization server receives a KYA token from an agent, checks it, links the
human principal to an account, and returns an ordinary OAuth access token for
the requested resource. The resource server needs no change beyond accepting
access tokens from this authorization server.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

import jwt

from . import errors
from .constants import (
    CLIENT_ID_PREFIX,
    GRANT_TYPE_TOKEN_EXCHANGE,
    KYA_TOKEN_TYPES,
    TOKEN_TYPE_ACCESS_TOKEN,
    TOKEN_TYPE_KYAPAY,
)
from .issuers import IssuerRegistry


def direct_client_id(claims: Mapping[str, Any]) -> str:
    """Client ID for the direct method: "kyapay:" iss "|" ori "|" apd.id "|" aid.id.
    A missing `ori` is the empty string, so there are always four parts."""
    apd = claims.get("apd") or {}
    aid = claims.get("aid") or {}
    return f"{CLIENT_ID_PREFIX}{claims.get('iss', '')}|{claims.get('ori') or ''}|{apd.get('id', '')}|{aid.get('id', '')}"


@dataclass(frozen=True)
class Principal:
    """Who the agent is acting for and who the agent is, from a verified KYA token."""

    human_id: str
    email: str | None
    email_verified: bool
    agent_id: str
    agent_name: str | None
    platform_id: str
    platform_name: str | None
    platform_verified: bool
    issuer: str
    token_id: str
    client_id: str
    scope: str | None
    claims: Mapping[str, Any] = field(repr=False, default_factory=dict)


@dataclass(frozen=True)
class Account:
    id: str
    scopes: tuple[str, ...] = ()
    extra_claims: Mapping[str, Any] = field(default_factory=dict)


#: Policy hook: map a verified principal to an account at this service for the
#: requested resource. Return None to require the human to link or sign up first.
LinkAccount = Callable[[Principal, str], Awaitable[Account | None]]


@dataclass
class ExchangeResult:
    access_token: str
    expires_in: int
    scope: str
    issued_token_type: str = TOKEN_TYPE_ACCESS_TOKEN
    token_type: str = "Bearer"

    def to_dict(self) -> dict:
        # RFC 8693 section 2.2.1
        return {
            "access_token": self.access_token,
            "issued_token_type": self.issued_token_type,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "scope": self.scope,
        }


@dataclass
class KyapayTokenExchange:
    issuer: str  # this authorization server's issuer URL
    signing_key: Any  # EC private key (P-256) for access tokens
    signing_kid: str
    trusted: IssuerRegistry
    resources: Mapping[str, tuple[str, ...]]  # resource URL -> scopes it may grant
    link_account: LinkAccount
    expected_audience: str | None = None  # this service's ID at the KYAPay issuer (`aud`)
    require_verified_human: bool = True
    access_token_ttl: int = 600
    max_kya_age: int = 3600  # reject KYA tokens issued longer ago than this
    leeway: int = 30
    now: Callable[[], float] = time.time

    async def exchange(self, form: Mapping[str, str]) -> ExchangeResult:
        """Handle a token endpoint POST. Raises errors.OAuthError on any decline."""
        self._check_request_shape(form)
        resource = form["resource"]
        if resource not in self.resources:
            raise errors.invalid_target("this authorization server does not issue tokens for that resource")

        principal = await self._verify(form["subject_token"])

        if form.get("client_id") and form["client_id"] != principal.client_id:
            if form["client_id"].startswith(CLIENT_ID_PREFIX):
                raise errors.invalid_client("client_id does not match the KYAPay token")
            raise errors.invalid_client("only the direct KYAPay client ID method is supported")
        if not form.get("client_id"):
            raise errors.invalid_client("client_id is required (direct method)")

        if self.require_verified_human and not principal.email_verified:
            raise errors.interaction_required("the human principal's identity is not verified")

        account = await self.link_account(principal, resource)
        if account is None:
            raise errors.interaction_required(
                "no account is linked to this person; they need to link or sign up once"
            )

        scope = self._grant_scope(form.get("scope"), principal.scope, account, resource)
        return ExchangeResult(self._mint(principal, account, resource, scope), self.access_token_ttl, scope)

    # ---- request checks -------------------------------------------------

    def _check_request_shape(self, form: Mapping[str, str]) -> None:
        if form.get("grant_type") != GRANT_TYPE_TOKEN_EXCHANGE:
            raise errors.unsupported_grant_type("grant_type must be token-exchange")
        if form.get("subject_token_type") != TOKEN_TYPE_KYAPAY:
            raise errors.invalid_request("subject_token_type must be urn:ietf:params:oauth:token-type:kyapay")
        if not form.get("subject_token"):
            raise errors.invalid_request("subject_token is required")
        if not form.get("resource"):
            raise errors.invalid_request("resource is required")
        rtt = form.get("requested_token_type")
        if rtt and rtt != TOKEN_TYPE_ACCESS_TOKEN:
            raise errors.invalid_request("requested_token_type must be access_token")
        if form.get("actor_token") or form.get("actor_token_type"):
            raise errors.invalid_request("actor_token is not used in KYAPay token exchange")
        if form.get("client_secret") or form.get("client_assertion"):
            raise errors.invalid_client("the direct method uses client authentication method 'none'")

    async def _verify(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
            unverified = jwt.decode(token, options={"verify_signature": False})
        except jwt.PyJWTError as e:
            raise errors.invalid_grant("subject_token is not a JWT") from e
        if header.get("alg") != "ES256":
            raise errors.invalid_grant("subject_token must be signed with ES256")
        if header.get("typ") not in KYA_TOKEN_TYPES:
            raise errors.invalid_grant("subject_token must be a KYA or KYA-PAY token")

        trusted = self.trusted.get(unverified.get("iss"))
        if trusted is None:
            # Checked before any key fetch: never resolve an untrusted issuer.
            raise errors.invalid_grant("subject_token issuer is not trusted here")
        key = await trusted.key(header.get("kid"), self.trusted.http_client)
        if key is None:
            raise errors.invalid_grant("subject_token signed with an unknown key")

        options = {"require": ["iss", "iat", "exp", "jti", "sub"], "verify_aud": False}
        try:
            claims = jwt.decode(token, key, algorithms=["ES256"], issuer=trusted.issuer, leeway=self.leeway, options=options)
        except jwt.ExpiredSignatureError as e:
            raise errors.invalid_grant("subject_token has expired") from e
        except jwt.PyJWTError as e:
            raise errors.invalid_grant(f"subject_token failed verification: {e}") from e

        if self.now() - claims["iat"] > self.max_kya_age:
            raise errors.invalid_grant("subject_token is too old")
        if trusted.env and claims.get("env") != trusted.env:
            raise errors.invalid_grant("subject_token is for another environment")
        if self.expected_audience:
            aud = claims.get("aud")
            auds = aud if isinstance(aud, list) else [aud]
            if self.expected_audience not in auds:
                raise errors.invalid_grant("subject_token was issued for another service")
        try:
            uuid.UUID(str(claims["jti"]))
        except ValueError as e:
            raise errors.invalid_grant("subject_token jti is not a UUID") from e

        hid, apd, aid = claims.get("hid"), claims.get("apd"), claims.get("aid")
        for name, part in (("hid", hid), ("apd", apd), ("aid", aid)):
            if not isinstance(part, dict) or not part.get("id"):
                raise errors.invalid_grant(f"subject_token is missing {name}.id")

        return Principal(
            human_id=str(hid["id"]),
            email=hid.get("email"),
            email_verified=hid.get("verified") is True,
            agent_id=str(aid["id"]),
            agent_name=aid.get("name"),
            platform_id=str(apd["id"]),
            platform_name=apd.get("name"),
            platform_verified=apd.get("verified") is True,
            issuer=claims["iss"],
            token_id=str(claims["jti"]),
            client_id=direct_client_id(claims),
            scope=claims.get("scope"),
            claims=claims,
        )

    def _grant_scope(self, requested: str | None, mission: str | None, account: Account, resource: str) -> str:
        allowed = set(self.resources[resource])
        if account.scopes:
            allowed &= set(account.scopes)
        if mission:
            # The KYA token's `scope` is the agent's authorized mission: never grant beyond it.
            allowed &= set(mission.split())
        wanted = set(requested.split()) if requested else allowed
        granted = wanted & allowed
        if not granted:
            raise errors.invalid_scope("no requested scope can be granted for this agent and resource")
        return " ".join(sorted(granted))

    def _mint(self, p: Principal, account: Account, resource: str, scope: str) -> str:
        now = int(self.now())
        claims = {
            "iss": self.issuer,
            "sub": account.id,
            "aud": resource,
            "iat": now,
            "exp": now + self.access_token_ttl,
            "jti": str(uuid.uuid4()),
            "client_id": p.client_id,
            "scope": scope,
            # RFC 8693 actor claim: the agent acting for the human, so the resource
            # can tell an agentic session from a human-present one.
            "act": {"sub": p.agent_id, "client_id": p.client_id},
            "kyapay": {
                "iss": p.issuer,
                "jti": p.token_id,
                "hid": p.human_id,
                "aid": p.agent_id,
                "apd": p.platform_id,
                "agent_name": p.agent_name,
                "platform_name": p.platform_name,
            },
            **dict(account.extra_claims),
        }
        return jwt.encode(claims, self.signing_key, algorithm="ES256", headers={"kid": self.signing_kid, "typ": "at+jwt"})
