"""Command line: `python -m conformance keygen ...` and `python -m conformance run ...`."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from . import ConformanceIssuer, DEFAULT_ISSUER, must_failures, run
from .checks import FAIL, PASS, SKIP, Result


def format_table(results: list[Result]) -> str:
    rows = [("CHECK", "SECTION", "LEVEL", "RESULT", "MESSAGE")]
    rows += [(r.check.id, r.check.section, r.check.level, r.outcome.status.upper(), r.outcome.message) for r in results]
    widths = [max(len(row[i]) for row in rows) for i in range(4)]
    lines = ["  ".join(cell.ljust(w) for cell, w in zip(row[:4], widths)) + "  " + row[4] for row in rows]
    count = {s: sum(r.outcome.status == s for r in results) for s in (PASS, FAIL, SKIP)}
    lines.append(f"\n{len(results)} checks: {count[PASS]} passed, {count[FAIL]} failed "
                 f"({len(must_failures(results))} MUST), {count[SKIP]} skipped")
    return "\n".join(lines)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m conformance",
                                description="KYAPay token exchange (draft -03, direct method) conformance kit")
    sub = p.add_subparsers(dest="command", required=True)

    k = sub.add_parser("keygen", help="create the test issuer's ES256 key and print its JWKS")
    k.add_argument("--out", required=True, help="PEM file to create (never overwritten)")

    r = sub.add_parser("run", help="run the checks against an authorization server")
    r.add_argument("--as-url", required=True, help="the authorization server's issuer identifier")
    r.add_argument("--resource", required=True, help="a resource URL the AS issues access tokens for")
    r.add_argument("--key", required=True, help="PEM file from keygen")
    r.add_argument("--email", required=True, help="verified email the AS links to a test account")
    r.add_argument("--issuer", default=DEFAULT_ISSUER, help=f"test issuer identifier (default {DEFAULT_ISSUER})")
    r.add_argument("--env", default="sandbox", help="`env` claim the AS expects (default sandbox)")
    r.add_argument("--audience", help="the AS's service ID at the issuer, sent as `aud` and `tsi`")
    r.add_argument("--scope", help="mission scope to put in the KYA token")
    r.add_argument("--json", action="store_true", help="print results as JSON")
    return p


def main(argv: list[str] | None = None, *, app=None) -> int:
    """Entry point. `app` runs against an in-process ASGI app instead of the network."""
    args = parser().parse_args(argv)
    if args.command == "keygen":
        issuer = ConformanceIssuer.generate()
        try:
            issuer.save(args.out)
        except FileExistsError:
            print(f"{args.out} already exists; refusing to overwrite a key", file=sys.stderr)
            return 2
        print(json.dumps(issuer.jwks(), indent=2))
        print(f"\nWrote {args.out}. Configure your AS to trust issuer {DEFAULT_ISSUER} with the JWKS above "
              "pinned (any other issuer ID works too; pass it to `run --issuer`).", file=sys.stderr)
        return 0

    issuer = ConformanceIssuer.load(args.key, issuer=args.issuer, env=args.env)
    results = asyncio.run(run(args.as_url, args.resource, issuer, args.email,
                              audience=args.audience, scope=args.scope, app=app))
    print(json.dumps([r.to_dict() for r in results], indent=2) if args.json else format_table(results))
    return 1 if must_failures(results) else 0
