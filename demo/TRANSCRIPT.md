# Demo transcript: agent login with KYAPay token exchange

An AI agent holding a KYA token buys from Acme Outdoor, a store it has never visited. The store's API is plain OAuth and has no Skyfire code in it.

**1. Maya's agent holds a KYA token from the issuer (Skyfire's role).**

```json
{
  "typ": "kya+jwt",
  "human": "maya@example.com",
  "verified": true,
  "agent": "Maya's shopping agent",
  "platform": "Acme Agents Inc.",
  "mission scope": "catalog:read cart:write orders:create"
}
```

**2. It adds a tent to the cart at** https://api.acme-outdoor.example/cart
- 401 from https://api.acme-outdoor.example/cart: the site points to its metadata at https://api.acme-outdoor.example/.well-known/oauth-protected-resource
- https://auth.acme-outdoor.example supports KYAPay token exchange; exchanging the KYA token for https://api.acme-outdoor.example
- got an access token, scope 'cart:write catalog:read orders:create', valid 600s

```json
{
  "cart": [
    {
      "sku": "tent-2p",
      "qty": 1
    }
  ]
}
```

**3. What the store's authorization server advertised (RFC 8414 + the KYAPay grant profile):**

```json
{
  "authorization_grant_profiles_supported": [
    "urn:ietf:params:oauth:grant-profile:kyapay"
  ],
  "grant_types_supported": [
    "urn:ietf:params:oauth:grant-type:token-exchange"
  ],
  "kyapay_issuers_supported": [
    "https://issuer.test"
  ]
}
```

**4. It checks out. Same access token, no login page, no account setup.**

```json
{
  "order_id": "ord_5001",
  "customer": "cust_1042",
  "total": 249.0,
  "session": "agentic",
  "agent": "Maya's shopping agent",
  "agent_platform": "Acme Agents Inc."
}
```
The store sees Maya's existing account and knows an agent placed the order (`act` claim).

**5. A stranger's agent tries the same store.**

```json
{
  "status": 403,
  "error": "interaction_required",
  "error_description": "no account is linked to this person; they need to link or sign up once"
}
```
Refused with a standard OAuth error: the person has to link an account once.

**6. A forged token (signed by someone other than the issuer).**

```json
{
  "status": 400,
  "error": "invalid_grant",
  "error_description": "subject_token failed verification: Signature verification failed"
}
```

**Result:** 1 order placed, for the verified and linked customer only.
