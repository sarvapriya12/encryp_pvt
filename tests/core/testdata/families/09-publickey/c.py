from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
from Crypto.PublicKey import ElGamal

def f(k, iv, n, d, s, p):
    rsa.generate_private_key(public_exponent=65537, key_size=2048)  # want: RSA
    ElGamal.generate(2048, d)  # want: ElGamal
    padding.PKCS1v15()  # want: RSAES-PKCS1-v1_5
    padding.OAEP(mgf=None, algorithm=None, label=None)  # want: RSAES-OAEP
