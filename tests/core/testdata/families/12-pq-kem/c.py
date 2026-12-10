import oqs

def f(k, iv, n, d, s, p):
    oqs.KeyEncapsulation("ML-KEM-512")  # want: ML-KEM-512
    oqs.KeyEncapsulation("ML-KEM-768")  # want: ML-KEM-768
    oqs.KeyEncapsulation("Kyber768")  # want: Kyber
    oqs.KeyEncapsulation("HQC-128")  # want: HQC
    oqs.KeyEncapsulation("Classic-McEliece-348864")  # want: Classic-McEliece
    oqs.KeyEncapsulation("FrodoKEM-640-AES")  # want: FrodoKEM
    oqs.KeyEncapsulation("sntrup761")  # want: sntrup761
    oqs.KeyEncapsulation("SIKE-p434")  # want: SIKE
