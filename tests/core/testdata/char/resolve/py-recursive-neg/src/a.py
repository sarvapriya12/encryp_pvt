import hashlib

def h(alg, n):
    if n > 0:
        h("md5", n - 1)
        return
    hashlib.new(alg)
