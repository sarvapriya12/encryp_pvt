# We moved from md5 and RSA to ML-KEM-768 last year.
import mylib

def md5(x):
    return x

def f(d):
    md5(d)
    mylib.sha1(d)
    note = "AES-256-GCM is mentioned in this help text only"
    aes = {"name": "rsa"}
    return note, aes
