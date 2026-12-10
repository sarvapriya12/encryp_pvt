# Fixture: never run.
import hashlib


def digest_with(name, data):
    return hashlib.new(name, data).digest()


def fixed_md5(data):
    return hashlib.md5(data).hexdigest()


def outer(n, data):
    return digest_with(n, data)
