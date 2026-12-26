import hashlib
import blake3
from Crypto.Hash import MD2, MD4, keccak, cSHAKE128, cSHAKE256

def f(k, iv, n, d, s, p):
    hashlib.md5(d)  # want: MD5
    hashlib.sha1(d)  # want: SHA-1
    hashlib.sha224(d)  # want: SHA-224
    hashlib.sha256(d)  # want: SHA-256
    hashlib.sha384(d)  # want: SHA-384
    hashlib.sha512(d)  # want: SHA-512
    hashlib.sha3_224(d)  # want: SHA3-224
    hashlib.sha3_256(d)  # want: SHA3-256
    hashlib.sha3_384(d)  # want: SHA3-384
    hashlib.sha3_512(d)  # want: SHA3-512
    hashlib.shake_128(d)  # want: SHAKE128
    hashlib.shake_256(d)  # want: SHAKE256
    hashlib.blake2b(d)  # want: BLAKE2b
    hashlib.blake2s(d)  # want: BLAKE2s
    blake3.blake3(d)  # want: BLAKE3
    hashlib.new("ripemd160", d)  # want: RIPEMD-160
    hashlib.new("sm3", d)  # want: SM3
    hashlib.new("sha512_224", d)  # want: SHA-512/224
    hashlib.new("sha512_256", d)  # want: SHA-512/256
    MD2.new(d)  # want: MD2
    MD4.new(d)  # want: MD4
    keccak.new(digest_bits=256)  # want: Keccak-256
    keccak.new(digest_bits=512)  # want: Keccak-512
    cSHAKE128.new()  # want: cSHAKE128
    cSHAKE256.new()  # want: cSHAKE256
