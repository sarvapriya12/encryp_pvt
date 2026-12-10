from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.kbkdf import KBKDFHMAC
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from Crypto.Protocol.KDF import PBKDF1
import argon2
import bcrypt

def f(k, iv, n, d, s, p):
    HKDF(algorithm=hashes.SHA256(), length=32, salt=s, info=b"x")  # want: HKDF
    Scrypt(salt=s, length=32, n=16384, r=8, p=1)  # want: scrypt
    KBKDFHMAC(algorithm=hashes.SHA256(), mode=None, length=32, rlen=4, llen=4, location=None, label=b"a", context=b"b", fixed=None)  # want: SP800-108-KDF
    ConcatKDFHash(algorithm=hashes.SHA256(), length=32, otherinfo=None)  # want: SP800-56C-KDF
    PBKDF1(p, s, 16)  # want: PBKDF1
    argon2.PasswordHasher()  # want: Argon2id
    bcrypt.hashpw(p, bcrypt.gensalt())  # want: bcrypt
