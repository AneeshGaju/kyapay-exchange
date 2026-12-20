"""KYAPay token exchange conformance kit: run it against any authorization server.

    results = await run(as_url, resource, issuer, email)            # over the network
    results = await run(as_url, resource, issuer, email, app=asgi)  # in-process ASGI app
"""

from __future__ import annotations

import httpx

from .checks import CHECKS, FAIL, MUST, PASS, SHOULD, SKIP, Check, Context, Outcome, Result, run_checks
from .issuer import DEFAULT_ISSUER, KYA, KYA_PAY, PAY, ConformanceIssuer

__all__ = ["run", "run_checks", "must_failures", "Context", "Check", "Outcome", "Result", "CHECKS",
           "ConformanceIssuer", "DEFAULT_ISSUER", "KYA", "KYA_PAY", "PAY", "MUST", "SHOULD", "PASS", "FAIL", "SKIP"]


async def run(as_url: str, resource: str, issuer: ConformanceIssuer, email: str, *, audience: str | None = None,
              scope: str | None = None, app=None, http: httpx.AsyncClient | None = None) -> list[Result]:
    """Run every check. Pass `app` (an ASGI app) to test in-process, or your own `http` client."""
    if http is not None:
        return await run_checks(Context(http, as_url, resource, issuer, email, audience, scope))
    transport = httpx.ASGITransport(app=app) if app is not None else None
    async with httpx.AsyncClient(transport=transport, timeout=15) as client:
        return await run_checks(Context(client, as_url, resource, issuer, email, audience, scope))


def must_failures(results: list[Result]) -> list[Result]:
    return [r for r in results if r.check.level == MUST and r.outcome.status == FAIL]
