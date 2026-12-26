# Fixture for the signals tests: nothing here is a candidate. Never run.
import jwt
import random
import requests
import secrets
import ssl

# See http://commented.corp.net/a and verify=False in the old code.
"""Docstring: ftp://docs.corp.net/x and ssl.CERT_NONE and algorithm="none"."""

SECURE = "https://api.corp.net/v1"
LOCAL = "http://localhost:8000/health"
LOCAL4 = "http://127.0.0.1:8000/health"
DOCS = "http://example.com/a"
EXAMPLE = "http://www.example.org/a"
INVALID = "http://svc.example.invalid/a"
NAMESPACE = "http://schemas.xmlsoap.org/soap/envelope/"
BARE = "ftp://"
SENTENCE = "Visit http://corp.net/help for details"


def fetch():
    return requests.get("https://svc.corp.net/data", verify=True)


def ctx():
    return ssl.create_default_context()


def modern():
    return ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def signed(payload, key):
    return jwt.encode(payload, key, algorithm="HS256")


def dice():
    return random.randint(1, 6)


def good_token():
    return secrets.token_hex(16)
