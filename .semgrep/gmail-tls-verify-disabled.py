import ssl
import httpx

def build_clients():
    # ruleid: sentinel-gmail-tls-verify-disabled
    c1 = httpx.Client(timeout=10.0, verify=False)

    # ruleid: sentinel-gmail-tls-verify-disabled
    c2 = httpx.Client(timeout=10.0, follow_redirects=True)

    # ruleid: sentinel-gmail-tls-verify-disabled
    ctx = ssl._create_unverified_context()

    # ok: sentinel-gmail-tls-verify-disabled
    c3 = httpx.Client(timeout=10.0, follow_redirects=False)
    return c1, c2, ctx, c3
