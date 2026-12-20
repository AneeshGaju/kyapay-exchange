"""OAuth error responses (RFC 6749 section 5.2, as used by RFC 8693 section 2.2.2)."""

from __future__ import annotations


class OAuthError(Exception):
    status_code = 400

    def __init__(self, error: str, description: str, status_code: int | None = None):
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        if status_code is not None:
            self.status_code = status_code

    def to_dict(self) -> dict:
        return {"error": self.error, "error_description": self.description}


def invalid_request(desc: str) -> OAuthError:
    return OAuthError("invalid_request", desc)


def invalid_grant(desc: str) -> OAuthError:
    # RFC 8693: subject_token invalid, expired, or not acceptable -> invalid_request is
    # also allowed, but invalid_grant is the common choice for a rejected assertion.
    return OAuthError("invalid_grant", desc)


def invalid_client(desc: str) -> OAuthError:
    return OAuthError("invalid_client", desc, 401)


def invalid_target(desc: str) -> OAuthError:
    return OAuthError("invalid_target", desc)  # RFC 8693 section 2.2.2


def unsupported_grant_type(desc: str) -> OAuthError:
    return OAuthError("unsupported_grant_type", desc)


def invalid_scope(desc: str) -> OAuthError:
    return OAuthError("invalid_scope", desc)


def interaction_required(desc: str) -> OAuthError:
    """The human principal must take part (link or verify) before access is granted."""
    return OAuthError("interaction_required", desc, 403)
