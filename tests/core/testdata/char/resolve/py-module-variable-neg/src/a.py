import hashlib
alg = "md5"
def other():
    alg = "sha256"
def run():
    hashlib.new(alg)
