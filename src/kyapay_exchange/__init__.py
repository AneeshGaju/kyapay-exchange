"""KYAPay Token Exchange: let verified AI agents into an OAuth-protected API with no login page."""

from .constants import GRANT_PROFILE_KYAPAY, GRANT_TYPE_TOKEN_EXCHANGE, TOKEN_TYPE_ACCESS_TOKEN, TOKEN_TYPE_KYAPAY
from .errors import OAuthError
from .exchange import Account, ExchangeResult, KyapayTokenExchange, Principal, direct_client_id
from .issuers import IssuerRegistry, TrustedIssuer

__all__ = [
    "KyapayTokenExchange", "Principal", "Account", "ExchangeResult", "direct_client_id",
    "IssuerRegistry", "TrustedIssuer", "OAuthError",
    "GRANT_TYPE_TOKEN_EXCHANGE", "TOKEN_TYPE_KYAPAY", "TOKEN_TYPE_ACCESS_TOKEN", "GRANT_PROFILE_KYAPAY",
]
__version__ = "0.1.0"
