# Fixture: never run. A wrapper nobody in this repository calls.
import hashlib


def digest_with(name, data):
    return hashlib.new(name, data).digest()
