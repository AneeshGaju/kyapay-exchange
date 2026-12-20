"""60-second demo: an AI agent buys a tent from a store it has never visited, with no login page.

    python demo/run_demo.py            # narrated run
    python demo/run_demo.py --markdown # same, as Markdown for TRANSCRIPT.md

Everything runs in-process. A local key stands in for Skyfire as the KYA issuer;
swap in `TrustedIssuer.skyfire_sandbox()` and a real sandbox KYA token to run it live.
"""

from __future__ import annotations

import asyncio
import json
import sys

import jwt

sys.path.insert(0, ".")
from demo.world import AS_URL, STORE_URL, build_world  # noqa: E402
from kyapay_exchange.client import ExchangeDeclined, KyapayAgent  # noqa: E402

MD = "--markdown" in sys.argv


def say(step: str, text: str = "") -> None:
    if MD:
        print(f"\n**{step}**" + (f" {text}" if text else ""))
    else:
        print(f"\n\033[1m{step}\033[0m {text}")


def show(obj) -> None:
    body = json.dumps(obj, indent=2)
    print(f"\n```json\n{body}\n```" if MD else "  " + body.replace("\n", "\n  "))


async def main() -> None:
    issuer, exchange, http, orders = build_world()
    if MD:
        print("# Demo transcript: agent login with KYAPay token exchange\n")
        print("An AI agent holding a KYA token buys from Acme Outdoor, a store it has never visited. "
              "The store's API is plain OAuth and has no Skyfire code in it.")

    say("1. Maya's agent holds a KYA token from the issuer (Skyfire's role).")
    kya = issuer.mint("maya@example.com")
    c = jwt.decode(kya, options={"verify_signature": False})
    show({"typ": "kya+jwt", "human": c["hid"]["email"], "verified": c["hid"]["verified"],
          "agent": c["aid"]["name"], "platform": c["apd"]["name"], "mission scope": c["scope"]})

    agent = KyapayAgent(kya, http=http)
    say("2. It adds a tent to the cart at", f"{STORE_URL}/cart")
    r = await agent.request("POST", f"{STORE_URL}/cart", json={"sku": "tent-2p"})
    for line in agent.log:
        print(("- " if MD else "   · ") + line)
    show(r.json())

    md = (await http.get(f"{AS_URL}/.well-known/oauth-authorization-server")).json()
    say("3. What the store's authorization server advertised (RFC 8414 + the KYAPay grant profile):")
    show({k: md[k] for k in ("authorization_grant_profiles_supported", "grant_types_supported", "kyapay_issuers_supported")})

    say("4. It checks out. Same access token, no login page, no account setup.")
    order = (await agent.request("POST", f"{STORE_URL}/checkout")).json()
    show(order)
    print(("" if MD else "   ") + "The store sees Maya's existing account and knows an agent placed the order (`act` claim).")

    say("5. A stranger's agent tries the same store.")
    stranger = KyapayAgent(issuer.mint("stranger@example.com", agent="Unknown agent"), http=http)
    try:
        await stranger.request("POST", f"{STORE_URL}/checkout")
    except ExchangeDeclined as e:
        show({"status": e.status, "error": e.error, "error_description": e.description})
        print(("" if MD else "   ") + "Refused with a standard OAuth error: the person has to link an account once.")

    say("6. A forged token (signed by someone other than the issuer).")
    from cryptography.hazmat.primitives.asymmetric import ec
    forged = KyapayAgent(issuer.mint(key=ec.generate_private_key(ec.SECP256R1())), http=http)
    try:
        await forged.request("POST", f"{STORE_URL}/checkout")
    except ExchangeDeclined as e:
        show({"status": e.status, "error": e.error, "error_description": e.description})

    say("Result:", f"{len(orders)} order placed, for the verified and linked customer only.")


if __name__ == "__main__":
    asyncio.run(main())
