from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def f(k, iv, n, d, s, p):
    Cipher(algorithms.AES(k), modes.ECB())  # want: ECB
    Cipher(algorithms.AES(k), modes.CBC(iv))  # want: CBC
    Cipher(algorithms.AES(k), modes.CFB(iv))  # want: CFB
    Cipher(algorithms.AES(k), modes.OFB(iv))  # want: OFB
    Cipher(algorithms.AES(k), modes.CTR(n))  # want: CTR
    Cipher(algorithms.AES(k), modes.XTS(n))  # want: XTS
