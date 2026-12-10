# Fixture: never run.
from util.crypto_utils import digest_with, outer, fixed_md5
import util.crypto_utils as cu


def one(data):
    return digest_with("sha1", data)


def by_keyword(data):
    return digest_with(name="md5", data=data)


def via_module(data):
    return cu.digest_with("sha256", data)


def unresolved(algo, data):
    return digest_with(algo, data)


def two_hops(data):
    return outer("md5", data)


def plain(data):
    return fixed_md5(data)
