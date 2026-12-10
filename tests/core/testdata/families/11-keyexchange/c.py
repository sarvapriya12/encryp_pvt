from cryptography.hazmat.primitives.asymmetric import dh, ec, x25519, x448

def f(k, iv, n, d, s, p):
    dh.generate_parameters(generator=2, key_size=2048)  # want: DH
    k.exchange(ec.ECDH(), d)  # want: ECDH
    x25519.X25519PrivateKey.generate()  # want: X25519
    x448.X448PrivateKey.generate()  # want: X448
