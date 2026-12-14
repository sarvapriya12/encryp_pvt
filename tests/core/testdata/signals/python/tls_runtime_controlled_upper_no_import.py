from local_helper import make_client

def f():
    make_client(ssl=AIOHTTP_CLIENT_SESSION_SSL)
    make_client(verify=REQUESTS_SSL_VERIFY)
    make_client(verify_certs=OPENSEARCH_VERIFY_CERTS)
    make_client(verify_ssl=MCP_VERIFY_SSL)
    make_client(ssl_assert_fingerprint=SSL_FINGERPRINT)
    make_client(verify=VERIFY_EMAIL)
    make_client(verify=REQUIRE_VERIFY)
