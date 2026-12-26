import hmac
from other import hashlib

def f(k, m):
    hmac.new(k, m, hashlib.md5)
    hmac.new(k, m, digestmod=hashlib.sha1)
