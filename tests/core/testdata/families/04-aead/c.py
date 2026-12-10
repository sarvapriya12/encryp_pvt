from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESCCM, AESOCB3, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

def f(k, iv, n, d, s, p):
    AESGCM(k)  # want: GCM
    AESCCM(k)  # want: CCM
    AESOCB3(k)  # want: OCB
    AESGCMSIV(k)  # want: GCM-SIV
    ChaCha20Poly1305(k)  # want: ChaCha20-Poly1305
    aes_key_wrap(k, d)  # want: AES-KW
