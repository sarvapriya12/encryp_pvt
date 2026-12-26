from cryptography.hazmat.primitives.ciphers import algorithms

def f(k, iv, n, d, s, p):
    algorithms.ARC4(k)  # want: RC4
    algorithms.ChaCha20(k, n)  # want: ChaCha20
    bytes(a ^ b for a, b in zip(d, k))  # gap: XOR-cipher
