import hashlib
import os


def from_env():
    return hashlib.new(os.environ["HASH_ALGO"])


def with_default():
    return hashlib.new(os.getenv("HASH_ALGO", "sha256"))


def missing():
    return hashlib.new(os.getenv("NOT_DEFINED_ANYWHERE"))


def via_local():
    name = os.environ.get("HASH_ALGO")
    return hashlib.new(name)


def only_default():
    return hashlib.new(os.getenv("NOT_DEFINED_ANYWHERE", "sha1"))
