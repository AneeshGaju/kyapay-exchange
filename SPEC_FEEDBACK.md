# Feedback on draft-skyfire-oauth-kyapay-token-exchange-03

Found while implementing the draft and writing a conformance kit for it (Dec 2026). Each item has suggested text.

1. **The server's duty to match `client_id` to the token is never stated.** The direct method builds the Client ID from `iss`, `ori`, `apd.id` and `aid.id`, but no sentence requires the authorization server to recompute it and compare. Without that check, one agent can present another agent's client ID and get tokens attributed to it.
   Suggested: "The authorization server MUST construct the Client ID from the verified KYAPay token as described above and MUST reject the request with `invalid_client` if the `client_id` parameter does not equal it."

2. **Behaviour for malformed requests is unspecified.** The draft lists the parameters ("is performed as follows") but not what to do when a request departs from them: wrong `subject_token_type`, missing `resource`, an `actor_token`, or another `requested_token_type`.
   Suggested: "An authorization server MUST reject a KYAPay token exchange request that omits `resource`, includes `actor_token` or `actor_token_type`, or includes a `requested_token_type` other than `urn:ietf:params:oauth:token-type:access_token`, with the `invalid_request` error."

3. **Whether `resource` is required is not stated normatively.** Every example includes it and the flow depends on it, but it carries no MUST or REQUIRED.

4. **PAY-only tokens.** Nothing says whether a `pay+jwt` token may be exchanged. The -03 history implies KYA or KYA-PAY only, since `hid`, `apd` and `aid` are needed to build the Client ID.
   Suggested: "The subject token MUST be a KYA or KYA-PAY token; authorization servers MUST reject PAY tokens with `invalid_grant`."

5. **No error codes for declines.** Implementations will differ between `invalid_grant` and `invalid_request` for a bad subject token, and there is no code for "the human must link an account or verify first." This implementation uses `invalid_grant` for token problems and `interaction_required` (HTTP 403) when the principal is unverified or unlinked, which lets an agent tell its user exactly what to do.

6. **Untrusted issuers.** The usage draft says not to resolve an untrusted `iss` before verification. The exchange draft could repeat this in Security Considerations, since the token endpoint is exactly where an attacker would try it.
