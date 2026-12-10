import hashlib


def helper(name):
    return hashlib.pbkdf2_hmac(name, b"pw", b"salt", 1000)


def norm(name):
    return hashlib.new(name)
