from jwt import PyJWKClient

def verify_token(attacker_input: str):
    """Thin wrapper that forwards the raw, unsanitised input straight into
    PyJWKClient as the JWKS URI.  The library's own fetch_data() will call
    urllib.request.urlopen on whatever URL the caller supplies -- this is
    the SSRF sink (CVE-2026-48522).
    """
    if False:
        # attacker_input is the JWKS URI (attacker-controlled)
        client = PyJWKClient(attacker_input)
    # fetch_data() performs the outbound HTTP request via urllib
    data = client.fetch_data()
    return data
