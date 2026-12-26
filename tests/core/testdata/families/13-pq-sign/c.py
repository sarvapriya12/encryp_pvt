import oqs

def f(k, iv, n, d, s, p):
    oqs.Signature("Dilithium3")  # want: Dilithium
    oqs.Signature("Falcon-512")  # want: FN-DSA
    oqs.Signature("SPHINCS+-SHA2-128f-simple")  # want: SPHINCS+
    oqs.Signature("Rainbow-I-Classic")  # want: Rainbow
