import jwt

def f(k, iv, n, d, s, p):
    jwt.encode(d, None, algorithm="none")  # want: JWS-none
