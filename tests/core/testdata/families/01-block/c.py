from cryptography.hazmat.primitives.ciphers import algorithms
from Crypto.Cipher import DES, ARC2

def f(k, iv, n, d, s, p):
    algorithms.AES(k)  # want: AES
    algorithms.TripleDES(k)  # want: 3DES
    algorithms.Blowfish(k)  # want: Blowfish
    algorithms.Camellia(k)  # want: Camellia
    algorithms.SM4(k)  # want: SM4
    DES.new(k, DES.MODE_ECB)  # want: DES
    ARC2.new(k, ARC2.MODE_CBC, iv)  # want: RC2
    algorithms.AES128(k)  # want: AES-128
    algorithms.AES256(k)  # want: AES-256
