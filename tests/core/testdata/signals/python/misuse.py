# Fixture for the signals tests. Intentionally insecure. Never run.
import hashlib
import hmac

import jwt
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KEY = b"0123456789abcdef"


def run(payload, h, pw):
    AES.new(KEY, AES.MODE_ECB)
    AES.new(key=KEY, mode=AES.MODE_ECB)
    AES.new(pw, AES.MODE_CBC, b"0123456789abcdef")
    AES.new(pw, AES.MODE_CBC, iv=b"0123456789abcdef")
    AES.new(pw, AES.MODE_GCM, nonce=b"0123456789ab")
    algorithms.AES(KEY)
    hmac.new(b"secret", payload)
    jwt.encode(payload, "secret")
    jwt.encode(payload, key="secret")
    hashlib.pbkdf2_hmac("sha256", b"hunter2", pw, 100000)
    hashlib.pbkdf2_hmac("sha256", pw, b"salt", 100000)
    PBKDF2HMAC(algorithm=h, length=32, salt=b"salt", iterations=100000)
    modes.CBC(b"0123456789abcdef")
