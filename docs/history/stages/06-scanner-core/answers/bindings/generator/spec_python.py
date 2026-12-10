from common import *

L = "python"
GROUPS = []

PY = {
    "hashlib": S("py:hashlib", "Python docs: hashlib", "https://docs.python.org/3/library/hashlib.html"),
    "hmac": S("py:hmac", "Python docs: hmac", "https://docs.python.org/3/library/hmac.html"),
    "ssl": S("py:ssl", "Python docs: ssl", "https://docs.python.org/3/library/ssl.html"),
    "secrets": S("py:secrets", "Python docs: secrets", "https://docs.python.org/3/library/secrets.html"),
    "random": S("py:random", "Python docs: random (Mersenne Twister core generator; page not fetched)",
                "https://docs.python.org/3/library/random.html", True),
    "os": S("py:os", "Python docs: os.urandom (page not fetched)", "https://docs.python.org/3/library/os.html", True),
    "cry-sym": S("py:cry-sym", "cryptography: Symmetric encryption", "https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/"),
    "cry-decrepit": S("py:cry-decrepit", "cryptography: Decrepit ciphers", "https://cryptography.io/en/latest/hazmat/decrepit/ciphers/"),
    "cry-hash": S("py:cry-hash", "cryptography: Cryptographic hashes", "https://cryptography.io/en/latest/hazmat/primitives/cryptographic-hashes/"),
    "cry-aead": S("py:cry-aead", "cryptography: Authenticated encryption", "https://cryptography.io/en/latest/hazmat/primitives/aead/"),
    "cry-fernet": S("py:cry-fernet", "cryptography: Fernet", "https://cryptography.io/en/latest/fernet/"),
    "cry-rsa": S("py:cry-rsa", "cryptography: RSA", "https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/"),
    "cry-ec": S("py:cry-ec", "cryptography: Elliptic curve cryptography", "https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ec/"),
    "cry-dh": S("py:cry-dh", "cryptography: Diffie-Hellman key exchange", "https://cryptography.io/en/latest/hazmat/primitives/asymmetric/dh/"),
    "cry-dsa": S("py:cry-dsa", "cryptography: DSA (page not fetched)", "https://cryptography.io/en/latest/hazmat/primitives/asymmetric/dsa/", True),
    "cry-ed": S("py:cry-ed", "cryptography: Ed25519, Ed448, X25519, X448 (pages not fetched)", "https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/", True),
    "cry-kdf": S("py:cry-kdf", "cryptography: Key derivation functions", "https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/"),
    "cry-hmac": S("py:cry-hmac", "cryptography: HMAC", "https://cryptography.io/en/latest/hazmat/primitives/mac/hmac/"),
    "cry-cmac": S("py:cry-cmac", "cryptography: CMAC, Poly1305, key wrapping (pages not fetched)", "https://cryptography.io/en/latest/hazmat/primitives/mac/cmac/", True),
    "pcd-cipher": S("py:pcd-cipher", "PyCryptodome: Symmetric ciphers (module list only)", "https://www.pycryptodome.org/src/cipher/cipher"),
    "pcd-hash": S("py:pcd-hash", "PyCryptodome: Hash functions", "https://www.pycryptodome.org/src/hash/hash"),
    "pcd-rsa": S("py:pcd-rsa", "PyCryptodome: RSA", "https://www.pycryptodome.org/src/public_key/rsa"),
    "pcd-kdf": S("py:pcd-kdf", "PyCryptodome: Key derivation functions", "https://www.pycryptodome.org/src/protocol/kdf"),
    "pcd-sig": S("py:pcd-sig", "PyCryptodome: signature modules (names only, from the RSA page)", "https://www.pycryptodome.org/src/public_key/rsa"),
    "pcd-rand": S("py:pcd-rand", "PyCryptodome: Crypto.Random (page not fetched)", "https://www.pycryptodome.org/src/random/random", True),
    "pcd-intro": S("py:pcd-intro", "PyCryptodome: Introduction (Crypto and Cryptodome namespaces)", "https://www.pycryptodome.org/src/introduction"),
    "pcx": S("py:pcx", "PyCryptodome: Introduction (pycryptodomex installs the Cryptodome namespace, no longer released from 4.0)", "https://www.pycryptodome.org/src/introduction"),
    "pycrypto": S("py:pycrypto", "PyPI: pycrypto 2.6.1 (API page not read: the frameset did not load)", "https://pypi.org/project/pycrypto/", True),
    "pycrypto-api": S("py:pycrypto-api", "PyCrypto API documentation (module list not read)", "https://www.dlitz.net/software/pycrypto/api/current/", True),
    "bcrypt": S("py:bcrypt", "PyPI: bcrypt", "https://pypi.org/project/bcrypt/"),
    "passlib": S("py:passlib", "Passlib: passlib.hash (scheme list; method names not confirmed on the fetched page)", "https://passlib.readthedocs.io/en/stable/lib/passlib.hash.html", True),
    "pyjwt": S("py:pyjwt", "PyJWT API reference", "https://pyjwt.readthedocs.io/en/stable/api.html"),
    "jose": S("py:jose", "python-jose: JWT module (page not fetched)", "https://python-jose.readthedocs.io/en/latest/jwt/index.html", True),
}


def PB(lib, sym, role, ent=None, ef=None, params=None, code=None, exp=None, src=None, notes="", more=(), also=()):
    last = sym.split(".")[-1]
    return Binding(L, lib, sym, role, ent=ent, ef=ef, params=params, pos=code, exp=exp, notes=notes,
                   srcs=[PY[src]], also=also, more=more, neg=f"lookalike.{last}(x)")


def grp(gid, title, imports, bs, neg=(), neg_imports=(), forbid=(), lookup_lib=""):
    GROUPS.append(Group(L, gid, title, imports, bs, neg=neg, neg_imports=neg_imports, forbid=forbid,
                        lookup_lib=lookup_lib))


# ------------------------------------------------------------------ hashlib
H = [("md5", "MD5"), ("sha1", "SHA-1"), ("sha224", "SHA-224"), ("sha256", "SHA-256"), ("sha384", "SHA-384"),
     ("sha512", "SHA-512")]
grp("py-hashlib-sha2", "hashlib md5, sha1 and SHA-2 constructors", ["import hashlib"],
    [PB("hashlib", f"hashlib.{n}", "hash", e, code=f'hashlib.{n}(b"x")', src="hashlib") for n, e in H],
    neg=[('hashlib.sha3_256(b"x")', [("hashlib", "hashlib.sha3_256", "SHA3-256")]),
         ('hashlib.sha512_256(b"x")', []),
         ('hashlib.sha_256(b"x")', []),
         ('hashlib.sha256x(b"x")', [])],
    forbid=["SHA-256", "SHA-512", "SHA-1", "MD5"])
H3 = [("sha3_224", "SHA3-224"), ("sha3_256", "SHA3-256"), ("sha3_384", "SHA3-384"), ("sha3_512", "SHA3-512"),
      ("shake_128", "SHAKE128"), ("shake_256", "SHAKE256"), ("blake2b", "BLAKE2b"), ("blake2s", "BLAKE2s")]
grp("py-hashlib-sha3-blake", "hashlib sha3, shake and blake2 constructors", ["import hashlib"],
    [PB("hashlib", f"hashlib.{n}", "hash", e, code=f'hashlib.{n}(b"x")', src="hashlib") for n, e in H3],
    neg=[('hashlib.sha256(b"x")', [("hashlib", "hashlib.sha256", "SHA-256")]),
         ('hashlib.sha3(b"x")', []), ('hashlib.keccak_256(b"x")', [])],
    forbid=["SHA3-256", "SHA3-512", "SHAKE128"])
grp("py-hashlib-new", "hashlib.new with an algorithm name", ["import hashlib"], [
    PB("hashlib", "hashlib.new", "hash", ef=(0, "name"), code='hashlib.new("sha256")', exp="SHA-256", src="hashlib",
       more=[('hashlib.new("md5")', "MD5"), ('hashlib.new("sha1")', "SHA-1"),
             ('hashlib.new("sha512_256")', "SHA-512/256"), ('hashlib.new("sha3_256")', "SHA3-256"),
             ('hashlib.new("SHA512")', "SHA-512")],
       notes="Algorithm names are lowercase in the docs; whole-name lookup after Normalize only.")],
    neg=[('hashlib.new("sha256-extra")', [("hashlib", "hashlib.new", "?")]),
         ('hashlib.new(name)', [("hashlib", "hashlib.new", "?")]),
         ('hashlib.new("not an algorithm")', [("hashlib", "hashlib.new", "?")])],
    forbid=["SHA-256"])
grp("py-hashlib-kdf", "hashlib pbkdf2_hmac, scrypt, file_digest", ["import hashlib"], [
    PB("hashlib", "hashlib.pbkdf2_hmac", "kdf", "PBKDF2", params=[(0, "hash"), (2, "iterations"), (3, "output-bytes")],
       code='hashlib.pbkdf2_hmac("sha256", pw, salt, 600000, 32)', src="hashlib"),
    PB("hashlib", "hashlib.scrypt", "kdf", "scrypt", code="hashlib.scrypt(pw, salt=salt, n=16384, r=8, p=1)",
       src="hashlib", notes="salt, n, r, p are keyword-only in the signature, so there are no positional params rules."),
    PB("hashlib", "hashlib.file_digest", "hash", ef=(1, "name"), code='hashlib.file_digest(f, "sha256")', exp="SHA-256",
       src="hashlib", more=[('hashlib.file_digest(f, "md5")', "MD5")],
       notes="The digest argument may also be a constructor or a callable; only a name string resolves.")],
    neg=[('hashlib.file_digest(f, hashlib.sha256)', [("hashlib", "hashlib.file_digest", "?")]),
         ('hashlib.pbkdf2(pw, salt, 1)', [])],
    forbid=[])
grp("py-hmac", "hmac module", ["import hmac"], [
    PB("hmac", "hmac.new", "mac", "HMAC", params=[(2, "hash")], code='hmac.new(key, msg, "sha256")', src="hmac",
       notes="digestmod is argument 2 and required since 3.8; a hashlib constructor passed as a value is an identifier and does not resolve."),
    PB("hmac", "hmac.digest", "mac", "HMAC", params=[(2, "hash")], code='hmac.digest(key, msg, "sha256")', src="hmac"),
    PB("hmac", "hmac.HMAC", "mac", "HMAC", params=[(2, "hash")], code='hmac.HMAC(key, msg, "sha256")', src="hmac")],
    neg=[("hmac.compare_digest(a, b)", []), ("hmac.newer(key, msg)", [])], forbid=["HMAC"])

# ---------------------------------------------------------------- rng
grp("py-csprng", "secrets, os.urandom, SystemRandom (the OS CSPRNG)", ["import secrets", "import os", "import random"], [
    PB("secrets", "secrets.token_bytes", "rng", "OS-CSPRNG", code="secrets.token_bytes(32)", src="secrets"),
    PB("secrets", "secrets.token_hex", "rng", "OS-CSPRNG", code="secrets.token_hex(32)", src="secrets"),
    PB("secrets", "secrets.token_urlsafe", "rng", "OS-CSPRNG", code="secrets.token_urlsafe(32)", src="secrets"),
    PB("secrets", "secrets.randbelow", "rng", "OS-CSPRNG", code="secrets.randbelow(10)", src="secrets"),
    PB("secrets", "secrets.randbits", "rng", "OS-CSPRNG", code="secrets.randbits(64)", src="secrets"),
    PB("secrets", "secrets.choice", "rng", "OS-CSPRNG", code="secrets.choice(items)", src="secrets"),
    PB("secrets", "secrets.SystemRandom", "rng", "OS-CSPRNG", code="secrets.SystemRandom()", src="secrets"),
    PB("random", "random.SystemRandom", "rng", "OS-CSPRNG", code="random.SystemRandom()", src="random",
       notes="random.SystemRandom reads os.urandom; the rest of the random module is not a CSPRNG."),
    PB("os", "os.urandom", "rng", "OS-CSPRNG", code="os.urandom(32)", src="os"),
    PB("os", "os.getrandom", "rng", "OS-CSPRNG", code="os.getrandom(32)", src="os"),
], neg=[("random.random()", [("random", "random.random", "MT19937")]),
        ("random.randint(0, 9)", [("random", "random.randint", "MT19937")]),
        ("secrets.compare_digest(a, b)", []), ("secrets.token_hexa(8)", [])],
    forbid=[])
R = ["random", "randint", "randrange", "choice", "choices", "sample", "shuffle", "getrandbits", "randbytes",
     "uniform", "seed", "gauss", "Random"]
grp("py-random", "random module (Mersenne Twister, not for security)", ["import random"], [
    PB("random", f"random.{n}", "rng", "MT19937", code=f"random.{n}({'' if n in ('random', 'Random') else 'x'})",
       src="random", notes="Docs: random is for modelling and simulation, not security.") for n in R],
    neg=[("secrets.token_hex(8)", [("secrets", "secrets.token_hex", "OS-CSPRNG")]),
         ("os.urandom(8)", [("os", "os.urandom", "OS-CSPRNG")]),
         ("random.SystemRandom()", [("random", "random.SystemRandom", "OS-CSPRNG")]),
         ("random.randomx()", [])],
    neg_imports=["import secrets", "import os"], forbid=[])

# ---------------------------------------------------------------- ssl
grp("py-ssl", "ssl.SSLContext protocol argument", ["import ssl"], [
    PB("ssl", "ssl.SSLContext", "encrypt", ef=(0, "protocol"), code="ssl.SSLContext(ssl.PROTOCOL_TLSv1)", exp="TLS-1.0",
       src="ssl", more=[("ssl.SSLContext(ssl.PROTOCOL_SSLv3)", "?"), ("ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)", "?"),
                        ("ssl.SSLContext()", "?")],
       notes="Identifier argument: ssl.PROTOCOL_TLSv1 is a registered protocol name; PROTOCOL_TLS_CLIENT names no fixed version and PROTOCOL_SSLv3 is not yet registered as a name of SSL-3.0 (knowledge data gap), so both stay unresolved.")],
    neg=[("ssl.create_default_context()", []), ("ssl.get_default_verify_paths()", []),
         ("myssl.SSLContext(ssl.PROTOCOL_TLSv1)", [])],
    neg_imports=["import myssl"], forbid=[])

# --------------------------------------------------- cryptography: hashes
CH = "cryptography.hazmat.primitives.hashes"
hs = [("SHA1", "SHA-1"), ("SHA224", "SHA-224"), ("SHA256", "SHA-256"), ("SHA384", "SHA-384"), ("SHA512", "SHA-512"),
      ("SHA512_224", "SHA-512/224"), ("SHA512_256", "SHA-512/256"), ("SHA3_224", "SHA3-224"), ("SHA3_256", "SHA3-256"),
      ("SHA3_384", "SHA3-384"), ("SHA3_512", "SHA3-512"), ("MD5", "MD5"), ("BLAKE2b", "BLAKE2b"), ("BLAKE2s", "BLAKE2s"),
      ("SM3", "SM3")]
bs = [PB("cryptography", f"{CH}.{n}", "hash", e, code=f"hashes.{n}()", src="cry-hash") for n, e in hs]
bs += [PB("cryptography", f"{CH}.SHAKE128", "hash", "SHAKE128", code="hashes.SHAKE128(32)", src="cry-hash"),
       PB("cryptography", f"{CH}.SHAKE256", "hash", "SHAKE256", code="hashes.SHAKE256(64)", src="cry-hash")]
grp("py-cryptography-hashes", "cryptography.hazmat.primitives.hashes", ["from cryptography.hazmat.primitives import hashes"], bs,
    neg=[("hashes.SHA2_256()", []), ("hashes.SHA256x()", []),
         ("fakehashes.SHA256()", []), ("cryptography_utils.hashes.SHA256()", []),
         ("mycryptography.hazmat.primitives.hashes.SHA256()", [])],
    neg_imports=["import fakecryptography.hazmat.primitives.hashes as fakehashes", "import cryptography_utils",
                 "import mycryptography.hazmat.primitives.hashes"],
    forbid=["SHA-256"])

CA = "cryptography.hazmat.primitives.ciphers.algorithms"
CD = "cryptography.hazmat.decrepit.ciphers.algorithms"
al = [("AES", "AES", "AES(key)", ""), ("AES128", "AES-128", "AES128(key)", ""), ("AES256", "AES-256", "AES256(key)", ""),
      ("ChaCha20", "ChaCha20", "ChaCha20(key, nonce)", ""), ("SM4", "SM4", "SM4(key)", ""),
      ("Camellia", "Camellia", "Camellia(key)", "Deprecated in the docs and moved out of primitives."),
      ("TripleDES", "3DES", "TripleDES(key)", "Moved to the decrepit module in newer releases; the old path is kept."),
      ("ARC4", "RC4", "ARC4(key)", "Moved to the decrepit module in newer releases; the old path is kept."),
      ("Blowfish", "Blowfish", "Blowfish(key)", "Older path; moved to the decrepit module in newer releases.")]
bs = [PB("cryptography", f"{CA}.{n}", "encrypt", e, code=f"algorithms.{c}", src="cry-sym", notes=nt) for n, e, c, nt in al]
dec = [("TripleDES", "3DES", "TripleDES(key)"), ("ARC4", "RC4", "ARC4(key)"), ("Blowfish", "Blowfish", "Blowfish(key)")]
bs2 = [PB("cryptography", f"{CD}.{n}", "encrypt", e, code=f"decrepit.{c}", src="cry-decrepit",
          notes="cryptography.hazmat.decrepit path.") for n, e, c in dec]
md = [("ECB", "ECB", "ECB()"), ("CBC", "CBC", "CBC(iv)"), ("CTR", "CTR", "CTR(nonce)"), ("OFB", "OFB", "OFB(iv)"),
      ("CFB", "CFB", "CFB(iv)"), ("CFB8", "CFB", "CFB8(iv)"), ("GCM", "GCM", "GCM(iv)"), ("XTS", "XTS", "XTS(tweak)")]
CM = "cryptography.hazmat.primitives.ciphers.modes"
bs3 = [PB("cryptography", f"{CM}.{n}", "encrypt", e, code=f"modes.{c}", src="cry-sym",
          notes="CFB8 is the 8-bit feedback variant; mapped to the CFB mode entity." if n == "CFB8" else "") for n, e, c in md]
grp("py-cryptography-algorithms", "cryptography cipher algorithms",
    ["from cryptography.hazmat.primitives.ciphers import algorithms",
     "from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit"], bs + bs2,
    neg=[("algorithms.AES512(key)", []), ("algorithms.Twofish(key)", []), ("cryptography.AES(key)", []),
         ("decrepit.DES(key)", [])],
    forbid=["AES-128", "AES-256"])
grp("py-cryptography-modes", "cryptography cipher modes", ["from cryptography.hazmat.primitives.ciphers import modes"], bs3,
    neg=[("modes.GCMSIV(iv)", []), ("modes.CBC2(iv)", [])], forbid=["GCM", "CBC"])

AEAD = "cryptography.hazmat.primitives.ciphers.aead"
grp("py-cryptography-aead", "cryptography AEAD classes and Fernet", [
    "from cryptography.hazmat.primitives.ciphers import aead",
    "from cryptography.fernet import Fernet"], [
    PB("cryptography", f"{AEAD}.ChaCha20Poly1305", "encrypt", "ChaCha20-Poly1305", code="aead.ChaCha20Poly1305(key)", src="cry-aead"),
    PB("cryptography", f"{AEAD}.AESGCM", "encrypt", "AES-GCM", code="aead.AESGCM(key)", src="cry-aead"),
    PB("cryptography", f"{AEAD}.AESCCM", "encrypt", "AES-CCM", code="aead.AESCCM(key)", src="cry-aead"),
    PB("cryptography", f"{AEAD}.AESOCB3", "encrypt", "OCB", code="aead.AESOCB3(key)", src="cry-aead",
       notes="Mapped to the OCB aead entity (AES-OCB3)."),
    PB("cryptography", f"{AEAD}.AESGCMSIV", "encrypt", "AES-GCM-SIV", code="aead.AESGCMSIV(key)", src="cry-aead"),
    PB("cryptography", f"{AEAD}.AESGCM.generate_key", "encrypt", "AES-GCM", params=[(0, "key-bits")],
       code="aead.AESGCM.generate_key(256)", src="cry-aead"),
    PB("cryptography", f"{AEAD}.AESCCM.generate_key", "encrypt", "AES-CCM", params=[(0, "key-bits")],
       code="aead.AESCCM.generate_key(128)", src="cry-aead"),
    PB("cryptography", "cryptography.fernet.Fernet", "encrypt", "Fernet", code="Fernet(key)", src="cry-fernet",
       notes="Fernet is AES-128-CBC with PKCS7 padding plus HMAC-SHA256 (docs)."),
    PB("cryptography", "cryptography.fernet.Fernet.generate_key", "encrypt", "Fernet", code="Fernet.generate_key()", src="cry-fernet"),
], neg=[("aead.AESGCMX(key)", []), ("aead.AESSIV(key)", []), ("Fernet2(key)", [])],
    forbid=["AES-GCM", "Fernet"])

AS = "cryptography.hazmat.primitives.asymmetric"
grp("py-cryptography-keys", "cryptography asymmetric key generation", [
    "from cryptography.hazmat.primitives.asymmetric import rsa, dsa, dh, ec, ed25519, ed448, x25519, x448"], [
    PB("cryptography", f"{AS}.rsa.generate_private_key", "encrypt", "RSA", params=[(1, "key-bits")],
       code="rsa.generate_private_key(65537, 2048)", src="cry-rsa",
       notes="Keyword form key_size=... has no positional index; the schema cannot name a keyword argument. Role is a default (encrypt or sign)."),
    PB("cryptography", f"{AS}.dsa.generate_private_key", "sign", "DSA", params=[(0, "key-bits")],
       code="dsa.generate_private_key(2048)", src="cry-dsa"),
    PB("cryptography", f"{AS}.dsa.generate_parameters", "sign", "DSA", params=[(0, "key-bits")],
       code="dsa.generate_parameters(2048)", src="cry-dsa"),
    PB("cryptography", f"{AS}.dh.generate_parameters", "key-agree", "DH", params=[(1, "key-bits")],
       code="dh.generate_parameters(2, 2048)", src="cry-dh"),
    PB("cryptography", f"{AS}.dh.DHParameterNumbers", "key-agree", "DH", code="dh.DHParameterNumbers(p, g)", src="cry-dh"),
    PB("cryptography", f"{AS}.ec.generate_private_key", "sign", "ECC", code="ec.generate_private_key(curve)", src="cry-ec",
       notes="Curve is argument 0 (usually a nested curve constructor call). Role is a default (sign or key-agree)."),
    PB("cryptography", f"{AS}.ec.derive_private_key", "sign", "ECC", code="ec.derive_private_key(secret, curve)", src="cry-ec"),
    PB("cryptography", f"{AS}.ec.ECDSA", "sign", "ECDSA", code="ec.ECDSA(h)", src="cry-ec"),
    PB("cryptography", f"{AS}.ec.ECDH", "key-agree", "ECDH", code="ec.ECDH()", src="cry-ec"),
    PB("cryptography", f"{AS}.ed25519.Ed25519PrivateKey.generate", "sign", "Ed25519", code="ed25519.Ed25519PrivateKey.generate()", src="cry-ed"),
    PB("cryptography", f"{AS}.ed25519.Ed25519PrivateKey.from_private_bytes", "sign", "Ed25519", code="ed25519.Ed25519PrivateKey.from_private_bytes(b)", src="cry-ed"),
    PB("cryptography", f"{AS}.ed25519.Ed25519PublicKey.from_public_bytes", "sign", "Ed25519", code="ed25519.Ed25519PublicKey.from_public_bytes(b)", src="cry-ed"),
    PB("cryptography", f"{AS}.ed448.Ed448PrivateKey.generate", "sign", "Ed448", code="ed448.Ed448PrivateKey.generate()", src="cry-ed"),
    PB("cryptography", f"{AS}.x25519.X25519PrivateKey.generate", "key-agree", "X25519", code="x25519.X25519PrivateKey.generate()", src="cry-ed"),
    PB("cryptography", f"{AS}.x448.X448PrivateKey.generate", "key-agree", "X448", code="x448.X448PrivateKey.generate()", src="cry-ed"),
], neg=[("rsa.generate_public_key(65537, 2048)", []), ("ec.generate_key(curve)", []),
        ("ed25519.Ed25519PrivateKey.generate_key()", []), ("fakersa.generate_private_key(65537, 2048)", [])],
    neg_imports=["import fakersa"], forbid=["RSA", "Ed25519", "X25519"])

curves = [("SECP256R1", "P-256"), ("SECP384R1", "P-384"), ("SECP521R1", "P-521"), ("SECP256K1", "secp256k1"),
          ("SECP224R1", "P-224"), ("BrainpoolP256R1", "brainpoolP256r1"), ("BrainpoolP384R1", "brainpoolP384r1"),
          ("BrainpoolP512R1", "brainpoolP512r1")]
grp("py-cryptography-curves", "cryptography elliptic curve classes", ["from cryptography.hazmat.primitives.asymmetric import ec"], [
    PB("cryptography", f"{AS}.ec.{n}", "key-agree", e, code=f"ec.{n}()", src="cry-ec",
       notes="Curve selection; the role depends on the consuming call.") for n, e in curves],
    neg=[("ec.SECP256R2()", []), ("ec.SECP192R1()", []), ("ec.SECT163K1()", [])], forbid=["P-256", "P-384"])

grp("py-cryptography-padding", "cryptography RSA padding classes", [
    "from cryptography.hazmat.primitives.asymmetric import padding"], [
    PB("cryptography", f"{AS}.padding.OAEP", "encrypt", "RSAES-OAEP", code="padding.OAEP(mgf=m, algorithm=h, label=None)", src="cry-rsa"),
    PB("cryptography", f"{AS}.padding.PSS", "sign", "RSASSA-PSS", code="padding.PSS(m, 32)", src="cry-rsa"),
    PB("cryptography", f"{AS}.padding.PKCS1v15", "encrypt", "RSAES-PKCS1-v1_5", code="padding.PKCS1v15()", src="cry-rsa",
       notes="Ambiguous by symbol: PKCS1v15 is used for both encryption (RSAES) and signatures (RSASSA); the schema allows one entity, so the encryption padding is bound and the consuming call (encrypt or sign) must decide.")],
    neg=[("padding.MGF1(h)", []), ("padding.PKCS1v16()", []), ("padding.OAEPX(m, h, None)", [])],
    forbid=["RSAES-OAEP", "RSASSA-PSS"])

KD = "cryptography.hazmat.primitives"
grp("py-cryptography-kdf-mac", "cryptography KDF, MAC and key wrap classes", [
    "from cryptography.hazmat.primitives.kdf import pbkdf2, scrypt, hkdf, kbkdf, argon2",
    "from cryptography.hazmat.primitives import hmac, cmac, keywrap",
    "from cryptography.hazmat.primitives import poly1305"], [
    PB("cryptography", f"{KD}.kdf.pbkdf2.PBKDF2HMAC", "kdf", "PBKDF2", params=[(1, "output-bytes"), (3, "iterations")],
       code="pbkdf2.PBKDF2HMAC(h, 32, salt, 600000)", src="cry-kdf"),
    PB("cryptography", f"{KD}.kdf.scrypt.Scrypt", "kdf", "scrypt", params=[(1, "output-bytes"), (2, "cost"), (4, "parallelism")],
       code="scrypt.Scrypt(salt, 32, 32768, 8, 1)", src="cry-kdf"),
    PB("cryptography", f"{KD}.kdf.hkdf.HKDF", "kdf", "HKDF", params=[(1, "output-bytes")],
       code="hkdf.HKDF(h, 32, salt, info)", src="cry-kdf"),
    PB("cryptography", f"{KD}.kdf.hkdf.HKDFExpand", "kdf", "HKDF", params=[(1, "output-bytes")],
       code="hkdf.HKDFExpand(h, 32, info)", src="cry-kdf"),
    PB("cryptography", f"{KD}.kdf.kbkdf.KBKDFHMAC", "kdf", "SP800-108-KDF", code="kbkdf.KBKDFHMAC(h, mode, 32, 4, 4, loc, label, ctx, None)", src="cry-kdf"),
    PB("cryptography", f"{KD}.kdf.kbkdf.KBKDFCMAC", "kdf", "SP800-108-KDF", code="kbkdf.KBKDFCMAC(a, mode, 32, 4, 4, loc, label, ctx, None)", src="cry-kdf"),
    PB("cryptography", f"{KD}.kdf.argon2.Argon2id", "kdf", "Argon2id", code="argon2.Argon2id(salt=s, length=32, iterations=3, lanes=4, memory_cost=65536)", src="cry-kdf",
       notes="All arguments are keyword-only; no positional params rules."),
    PB("cryptography", f"{KD}.kdf.argon2.Argon2i", "kdf", "Argon2i", code="argon2.Argon2i(salt=s, length=32, iterations=3, lanes=4, memory_cost=65536)", src="cry-kdf"),
    PB("cryptography", f"{KD}.kdf.argon2.Argon2d", "kdf", "Argon2d", code="argon2.Argon2d(salt=s, length=32, iterations=3, lanes=4, memory_cost=65536)", src="cry-kdf"),
    PB("cryptography", f"{KD}.hmac.HMAC", "mac", "HMAC", params=[(1, "hash")], code="hmac.HMAC(key, h)", src="cry-hmac",
       notes="The algorithm argument is a hash object (a nested call such as hashes.SHA256())."),
    PB("cryptography", f"{KD}.cmac.CMAC", "mac", "CMAC", code="cmac.CMAC(alg)", src="cry-cmac"),
    PB("cryptography", f"{KD}.poly1305.Poly1305", "mac", "Poly1305", code="poly1305.Poly1305(key)", src="cry-cmac"),
    PB("cryptography", f"{KD}.keywrap.aes_key_wrap", "encrypt", "AES-KW", code="keywrap.aes_key_wrap(kek, key)", src="cry-cmac"),
    PB("cryptography", f"{KD}.keywrap.aes_key_unwrap", "encrypt", "AES-KW", code="keywrap.aes_key_unwrap(kek, wrapped)", src="cry-cmac"),
], neg=[("pbkdf2.PBKDF2(h, 32, salt, 1)", []), ("argon2.Argon2(salt=s)", []), ("hmac.HMACX(key, h)", []),
        ("hmac.compare_digest(a, b)", [])],
    forbid=["PBKDF2", "HMAC", "Argon2id"])

# ------------------------------------------------ PyCryptodome family
def crypto_family(slugp, lib, ns, modern, srcs):
    """pycryptodome (Crypto), pycrypto (Crypto, legacy) and pycryptodomex (Cryptodome)."""
    c = srcs["cipher"]
    h = srcs["hash"]
    sym = lambda m, n: f"{ns}.{m}.{n}"
    kw = dict(role="encrypt")
    ciphers = [("AES", "AES", "AES.new(key, AES.MODE_ECB)", [(1, "mode")]),
               ("DES", "DES", "DES.new(key, DES.MODE_ECB)", [(1, "mode")]),
               ("DES3", "3DES", "DES3.new(key, DES3.MODE_ECB)", [(1, "mode")]),
               ("ARC2", "RC2", "ARC2.new(key, ARC2.MODE_ECB)", [(1, "mode")]),
               ("ARC4", "RC4", "ARC4.new(key)", None),
               ("Blowfish", "Blowfish", "Blowfish.new(key, Blowfish.MODE_ECB)", [(1, "mode")]),
               ("PKCS1_OAEP", "RSAES-OAEP", "PKCS1_OAEP.new(rsa_key)", None),
               ("PKCS1_v1_5", "RSAES-PKCS1-v1_5", "PKCS1_v1_5.new(rsa_key)", None)]
    if modern:
        ciphers += [("ChaCha20", "ChaCha20", "ChaCha20.new(key=key)", None),
                    ("ChaCha20_Poly1305", "ChaCha20-Poly1305", "ChaCha20_Poly1305.new(key=key)", None)]
    else:
        ciphers += [("XOR", "XOR-cipher", "XOR.new(key)", None)]
    cb = [PB(lib, sym("Cipher", f"{m}.new"), "encrypt", e, params=p, code=code, src=c,
             notes="Mode argument is a constant identifier (AES.MODE_ECB); it is not resolved by name." if p else "")
          for m, e, code, p in ciphers]
    cimp = f"from {ns}.Cipher import " + ", ".join(m for m, *_ in ciphers)
    # fix symbol: Crypto.Cipher.AES.new
    grp(f"py-{slugp}-cipher", f"{lib}: {ns}.Cipher modules", [cimp], cb,
        neg=[("AES.news(key)", []), ("AESX.new(key)", [])], forbid=[], lookup_lib=lib)

    hashes_ = [("MD2", "MD2"), ("MD4", "MD4"), ("MD5", "MD5"), ("SHA256", "SHA-256"), ("SHA384", "SHA-384"),
               ("SHA512", "SHA-512")]
    if modern:
        hashes_ += [("SHA1", "SHA-1"), ("SHA224", "SHA-224"), ("SHA3_224", "SHA3-224"), ("SHA3_256", "SHA3-256"),
                    ("SHA3_384", "SHA3-384"), ("SHA3_512", "SHA3-512"), ("RIPEMD160", "RIPEMD-160"),
                    ("BLAKE2b", "BLAKE2b"), ("BLAKE2s", "BLAKE2s"), ("SHAKE128", "SHAKE128"), ("SHAKE256", "SHAKE256")]
    else:
        hashes_ += [("SHA", "SHA-1"), ("RIPEMD", "RIPEMD-160")]
    hb = [PB(lib, sym("Hash", f"{m}.new"), "hash", e, code=f"{m}.new(b'x')", src=h,
             notes="In pycrypto the module Crypto.Hash.SHA is SHA-1; it is not SHA-256." if m == "SHA" else "")
          for m, e in hashes_]
    hb.append(PB(lib, sym("Hash", "HMAC.new"), "mac", "HMAC", code="HMAC.new(key, msg, SHA256)", src=h,
                 notes="digestmod is a module object; no hash params rule."))
    mods = [m for m, _ in hashes_] + ["HMAC"]
    if modern:
        hb.append(PB(lib, sym("Hash", "CMAC.new"), "mac", "CMAC", code="CMAC.new(key, ciphermod=AES)", src=h))
        hb.append(PB(lib, sym("Hash", "Poly1305.new"), "mac", "Poly1305", code="Poly1305.new(key=key, cipher=AES)", src=h))
        mods += ["CMAC", "Poly1305"]
    grp(f"py-{slugp}-hash", f"{lib}: {ns}.Hash modules", [f"from {ns}.Hash import " + ", ".join(mods)], hb,
        neg=[("SHA256.news(b'x')", []), ("SHA2.new(b'x')", [])], forbid=[], lookup_lib=lib)

    pk = [("RSA", "RSA", "generate", "RSA.generate(2048)", [(0, "key-bits")]),
          ("RSA", "RSA", "construct", "RSA.construct((n, e))", None),
          ("DSA", "DSA", "generate", "DSA.generate(2048)", [(0, "key-bits")]),
          ("ElGamal", "ElGamal", "generate", "ElGamal.generate(2048, rf)", [(0, "key-bits")])]
    pk.append(("RSA", "RSA", "import_key" if modern else "importKey", "RSA.import_key(data)" if modern else "RSA.importKey(data)", None))
    if modern:
        pk.append(("ECC", "ECC", "generate", "ECC.generate(curve='P-256')", None))
    pb = [PB(lib, sym("PublicKey", f"{m}.{fn}"), "encrypt" if m in ("RSA", "ElGamal") else "sign", e, params=p, code=code, src="pcd-rsa" if modern else srcs["pk"],
             notes="Role is a default." + (" curve= is keyword-only." if m == "ECC" else ""))
          for m, e, fn, code, p in pk]
    pmods = sorted({m for m, *_ in pk})
    grp(f"py-{slugp}-publickey", f"{lib}: {ns}.PublicKey modules", [f"from {ns}.PublicKey import " + ", ".join(pmods)], pb,
        neg=[("RSA.generate_key(2048)", []), ("DSS.generate(2048)", [])], forbid=[], lookup_lib=lib)

    sg = [("PKCS1_v1_5", "RSASSA-PKCS1-v1_5", "PKCS1_v1_5.new(key)"), ("PKCS1_PSS", "RSASSA-PSS", "PKCS1_PSS.new(key)")]
    if modern:
        sg += [("pkcs1_15", "RSASSA-PKCS1-v1_5", "pkcs1_15.new(key)"), ("pss", "RSASSA-PSS", "pss.new(key)"),
               ("eddsa", "EdDSA", "eddsa.new(key, 'rfc8032')")]
    sb = [PB(lib, sym("Signature", f"{m}.new"), "sign", e, code=code, src=srcs["sig"]) for m, e, code in sg]
    grp(f"py-{slugp}-signature", f"{lib}: {ns}.Signature modules", [f"from {ns}.Signature import " + ", ".join(m for m, *_ in sg)], sb,
        neg=[("pss.news(key)", []), ("pkcs1_16.new(key)", [])], forbid=[], lookup_lib=lib)

    kd = [("PBKDF2", "PBKDF2", [(2, "output-bytes"), (3, "iterations")], "PBKDF2(pw, salt, 32, 600000)"),
          ("PBKDF1", "PBKDF1", None, "PBKDF1(pw, salt, 16, 1000)")]
    if modern:
        kd += [("scrypt", "scrypt", [(2, "output-bytes"), (3, "cost"), (5, "parallelism")], "scrypt(pw, salt, 32, 32768, 8, 1)"),
               ("bcrypt", "bcrypt", [(1, "cost")], "bcrypt(pw, 12)"),
               ("HKDF", "HKDF", [(1, "output-bytes")], "HKDF(master, 32, salt, SHA256)"),
               ("SP800_108_Counter", "SP800-108-KDF", None, "SP800_108_Counter(master, 32, prf)")]
    kb = [PB(lib, sym("Protocol.KDF", n), "kdf", e, params=p, code=code, src=srcs["kdf"]) for n, e, p, code in kd]
    grp(f"py-{slugp}-kdf", f"{lib}: {ns}.Protocol.KDF", [f"from {ns}.Protocol.KDF import " + ", ".join(n for n, *_ in kd)], kb,
        neg=[("PBKDF3(pw, salt, 32, 1)", []), ("PBKDF2X(pw, salt, 32, 1)", [])], forbid=[], lookup_lib=lib)

    rb = [PB(lib, f"{ns}.Random.get_random_bytes", "rng", "OS-CSPRNG", code="get_random_bytes(32)", src=srcs["rand"]),
          PB(lib, f"{ns}.Random.new", "rng", "OS-CSPRNG", code="Random.new()", src=srcs["rand"])]
    for n in ["randint", "choice", "getrandbits", "randrange", "sample", "shuffle"]:
        rb.append(PB(lib, f"{ns}.Random.random.{n}", "rng", "OS-CSPRNG", code=f"crandom.{n}(x)", src=srcs["rand"]))
    grp(f"py-{slugp}-random", f"{lib}: {ns}.Random", [f"from {ns}.Random import get_random_bytes", f"from {ns} import Random",
                                                   f"from {ns}.Random import random as crandom"], rb,
        neg=[("Random.news()", []), ("get_random_byte(32)", [])], forbid=[], lookup_lib=lib)


crypto_family("pycryptodome", "pycryptodome", "Crypto", True,
              dict(cipher="pcd-cipher", hash="pcd-hash", pk="pcd-rsa", sig="pcd-sig", kdf="pcd-kdf", rand="pcd-rand"))
crypto_family("pycryptodomex", "pycryptodomex", "Cryptodome", True,
              dict(cipher="pcx", hash="pcx", pk="pcx", sig="pcx", kdf="pcx", rand="pcx"))
crypto_family("pycrypto", "pycrypto", "Crypto", False,
              dict(cipher="pycrypto-api", hash="pycrypto-api", pk="pycrypto-api", sig="pycrypto-api", kdf="pycrypto-api", rand="pycrypto-api"))

# ----------------------------------------- bcrypt, passlib, jwt
grp("py-bcrypt", "bcrypt package", ["import bcrypt"], [
    PB("bcrypt", "bcrypt.hashpw", "kdf", "bcrypt", code="bcrypt.hashpw(pw, salt)", src="bcrypt"),
    PB("bcrypt", "bcrypt.checkpw", "kdf", "bcrypt", code="bcrypt.checkpw(pw, hashed)", src="bcrypt"),
    PB("bcrypt", "bcrypt.gensalt", "kdf", "bcrypt", params=[(0, "cost")], code="bcrypt.gensalt(12)", src="bcrypt",
       notes="Argument 0 is rounds (the work factor, log2)."),
], neg=[("bcrypt.kdf(pw, salt, 32, 100)", []), ("bcrypt.hashpw2(pw, salt)", []), ("bcryptx.hashpw(pw, salt)", [])],
    neg_imports=["import bcryptx"], forbid=["bcrypt"])

PL = [("bcrypt", "bcrypt"), ("argon2", "Argon2"), ("scrypt", "scrypt"), ("pbkdf2_sha1", "PBKDF2"),
      ("pbkdf2_sha256", "PBKDF2"), ("pbkdf2_sha512", "PBKDF2")]
pb = []
for n, e in PL:
    for m in ("hash", "verify"):
        pb.append(PB("passlib", f"passlib.hash.{n}.{m}", "kdf", e, code=f"{n}.{m}(pw)" if m == "hash" else f"{n}.verify(pw, h)",
                     src="passlib", notes="The hash behind pbkdf2_shaN is in the scheme name, not a separate argument." if n.startswith("pbkdf2") else ""))
grp("py-passlib", "passlib.hash schemes", ["from passlib.hash import bcrypt, argon2, scrypt, pbkdf2_sha1, pbkdf2_sha256, pbkdf2_sha512"], pb,
    neg=[("bcrypt.identify(h)", []), ("md5_crypt.hash(pw)", []), ("bcrypt.hasher(pw)", [])],
    forbid=[])

grp("py-jwt", "PyJWT and python-jose encode (algorithm name)", ["import jwt", "from jose import jwt as josejwt"], [
    PB("pyjwt", "jwt.encode", "sign", ef=(2, "jose-alg"), code='jwt.encode(payload, key, algorithm="HS256")', exp="HMAC-SHA-256",
       src="pyjwt", more=[('jwt.encode(payload, key, "RS256")', "SHA256withRSA"),
                          ('jwt.encode(payload, None, algorithm="none")', "JWS-none"),
                          ('jwt.encode(payload, key, algorithm=algo)', "?")],
       notes="algorithm is argument 2 (default HS256 in the signature when omitted; an omitted argument is not read). Keyword arguments are matched by position only."),
    PB("python-jose", "jose.jwt.encode", "sign", ef=(2, "jose-alg"), code='josejwt.encode(claims, key, algorithm="HS256")',
       exp="HMAC-SHA-256", src="jose", more=[('josejwt.encode(claims, key, algorithm="ES256")', "SHA256withECDSA")]),
], neg=[('jwt.decode(token, key, algorithms=["HS256"])', []), ('jwt.get_unverified_header(token)', []),
        ('jwt.encode(payload, key, algorithm="HS256-ish")', [("pyjwt", "jwt.encode", "?")]),
        ('myjwt.encode(payload, key, algorithm="HS256")', [])],
    neg_imports=["import myjwt"], forbid=[])
