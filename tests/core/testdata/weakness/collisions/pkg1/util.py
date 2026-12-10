import hashlib


def helper(name):
    return hashlib.new(name)


def norm(name):
    return name.lower()
