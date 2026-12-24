_WRITE_OR_BROAD_MAIL_SCOPES = frozenset({
    # ok: sentinel-gmail-broad-oauth-scope
    "https://mail.google.com/",
    # ok: sentinel-gmail-broad-oauth-scope
    "https://www.googleapis.com/auth/gmail.modify",
})

# ok: sentinel-gmail-broad-oauth-scope
GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"

# ruleid: sentinel-gmail-broad-oauth-scope
BAD_SCOPE_1 = "https://www.googleapis.com/auth/gmail.modify"

def request_scope():
    return {
        # ruleid: sentinel-gmail-broad-oauth-scope
        "scope": "https://mail.google.com/",
    }
