# Fixture for the signals tests. Intentionally insecure. Never run.
import hashlib
import hmac
import os

import jwt
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import modes


def run(payload, key, pw):
    salt = os.urandom(16)
    AES.new(key, AES.MODE_CBC, os.urandom(16))
    hmac.new(key, payload)
    jwt.encode(payload, os.environ["SECRET"])
    hashlib.pbkdf2_hmac("sha256", pw, salt, 100000)
    modes.CBC(os.urandom(16))
