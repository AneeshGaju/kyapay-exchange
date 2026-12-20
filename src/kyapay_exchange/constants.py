"""Identifiers from draft-skyfire-oauth-kyapay-token-exchange-03 and the RFCs it builds on."""

GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"  # RFC 8693
TOKEN_TYPE_KYAPAY = "urn:ietf:params:oauth:token-type:kyapay"  # draft, IANA section
TOKEN_TYPE_ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"  # RFC 8693
GRANT_PROFILE_KYAPAY = "urn:ietf:params:oauth:grant-profile:kyapay"  # draft, AS metadata section
CLIENT_ID_PREFIX = "kyapay:"  # draft, direct method

KYA_TOKEN_TYPES = {"kya+jwt", "kya-pay+jwt"}
