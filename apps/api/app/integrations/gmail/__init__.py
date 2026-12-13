"""Read-only Gmail CLI integration package."""

from app.integrations.gmail.client import (
    GmailClientError,
    GmailHistoryExpiredError,
    GmailMessageMalformedError,
    GmailMessageOversizedError,
    GmailRateLimitError,
    GmailReadOnlyClient,
    GmailReadOnlyViolationError,
)
from app.integrations.gmail.config import (
    GMAIL_READONLY_SCOPE,
    GmailConfigError,
    GmailEndpointConfig,
    GmailOAuthClientConfig,
    load_gmail_client_config,
    mask_secret,
    resolve_gmail_endpoints,
)
from app.integrations.gmail.oauth import (
    GmailOAuthError,
    GmailTokenRevokedError,
    get_valid_access_token,
    revoke_token,
    run_oauth_connect,
)
from app.integrations.gmail.token_store import GmailCredentials, GmailTokenStore, GmailTokenStoreError

__all__ = [
    "GMAIL_READONLY_SCOPE",
    "GmailClientError",
    "GmailConfigError",
    "GmailCredentials",
    "GmailEndpointConfig",
    "GmailHistoryExpiredError",
    "GmailMessageMalformedError",
    "GmailMessageOversizedError",
    "GmailOAuthClientConfig",
    "GmailOAuthError",
    "GmailRateLimitError",
    "GmailReadOnlyClient",
    "GmailReadOnlyViolationError",
    "GmailTokenRevokedError",
    "GmailTokenStore",
    "GmailTokenStoreError",
    "get_valid_access_token",
    "load_gmail_client_config",
    "mask_secret",
    "revoke_token",
    "run_oauth_connect",
    "resolve_gmail_endpoints",
]
