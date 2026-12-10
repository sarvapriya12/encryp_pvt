from common import *

L = "go"


def gs(path, fetched=True, title=None):
    return S("go:" + path, title or f"Go package {path}", f"https://pkg.go.dev/{path}", verify=not fetched)


# fetched and read 2026-12-09
for p in ["crypto/md5", "crypto/sha1", "crypto/sha256", "crypto/sha512", "crypto/sha3", "crypto/aes", "crypto/des",
          "crypto/rc4", "crypto/cipher", "crypto/rsa", "crypto/ecdsa", "crypto/ed25519", "crypto/elliptic",
          "crypto/ecdh", "crypto/hmac", "crypto/dsa", "crypto/rand", "math/rand", "math/rand/v2", "crypto/tls",
          "crypto/pbkdf2", "crypto/hkdf", "crypto/mlkem", "golang.org/x/crypto/bcrypt", "golang.org/x/crypto/argon2",
          "golang.org/x/crypto/scrypt", "golang.org/x/crypto/pbkdf2", "golang.org/x/crypto/hkdf",
          "golang.org/x/crypto/chacha20poly1305", "golang.org/x/crypto/sha3", "golang.org/x/crypto/blake2b",
          "golang.org/x/crypto/blowfish", "golang.org/x/crypto/curve25519", "golang.org/x/crypto/ripemd160",
          "golang.org/x/crypto/md4", "golang.org/x/crypto/chacha20"]:
    gs(p)
# not read in full
gs("crypto/x509", fetched=False, title="Go package crypto/x509 (function list not read in full)")
gs("golang.org/x/crypto/blake2s", fetched=False)

GROUPS = []


def local(lib):
    parts = lib.split("/")
    n = parts[-1]
    if re.fullmatch(r"v\d+", n):
        n = parts[-2]
    return n


def GB(lib, name, role, ent=None, ef=None, params=None, a="d", lhs="_ = ", exp=None, src=None,
       notes="", also=(), al=None, kind="call"):
    pkg = al or local(lib)
    sym = f"{lib}.{name}"
    if kind == "call":
        code = f"{lhs}{pkg}.{name}({a})"
    else:
        code = a
    b = Binding(L, lib, sym, role, ent=ent, ef=ef, params=params, pos=code, exp=exp,
                notes=notes, srcs=[src or "go:" + lib], also=also,
                neg=f"lookalike.{name}({a})")
    return b


def GI(path, ent, role, src=None, notes=""):
    """Import binding: the symbol of an import observation is the import path."""
    b = Binding(L, path, path, role, ent=ent, pos=f'import "{path}"', notes=notes,
                srcs=[src or "go:" + path], toplevel=True,
                neg='import "example.com/' + path + '"')
    return b


def imp(path, al=None):
    return f'{al + " " if al else ""}"{path}"'


NB = lambda lib, name: (lib, f"{lib}.{name}")

# ---------------------------------------------------------------- hashes
GROUPS.append(Group(L, "go-md5-sha1", "crypto/md5 and crypto/sha1", [imp("crypto/md5"), imp("crypto/sha1")], [
    GB("crypto/md5", "Sum", "hash", "MD5"),
    GB("crypto/md5", "New", "hash", "MD5", a="", lhs="h := "),
    GB("crypto/sha1", "Sum", "hash", "SHA-1"),
    GB("crypto/sha1", "New", "hash", "SHA-1", a="", lhs="h := "),
], neg=[
    ("_ = sha256.Sum256(d)", [("crypto/sha256", "crypto/sha256.Sum256", "SHA-256")]),
    ("_ = md5x.Sum(d)", []),
], neg_imports=[imp("crypto/sha256"), imp("example.com/md5x", "md5x")], forbid=["MD5", "SHA-1"]))

GROUPS.append(Group(L, "go-sha256", "crypto/sha256 (not sha512/256, not sha3)", [imp("crypto/sha256")], [
    GB("crypto/sha256", "Sum256", "hash", "SHA-256"),
    GB("crypto/sha256", "Sum224", "hash", "SHA-224"),
    GB("crypto/sha256", "New", "hash", "SHA-256", a="", lhs="h := "),
    GB("crypto/sha256", "New224", "hash", "SHA-224", a="", lhs="h := "),
], neg=[
    ("_ = sha512.Sum512_256(d)", [("crypto/sha512", "crypto/sha512.Sum512_256", "SHA-512/256")]),
    ("h := sha512.New512_256()", [("crypto/sha512", "crypto/sha512.New512_256", "SHA-512/256")]),
    ("_ = sha3.Sum256(d)", [("crypto/sha3", "crypto/sha3.Sum256", "SHA3-256")]),
    ("_ = sha256x.Sum256(d)", []),
], neg_imports=[imp("crypto/sha512"), imp("crypto/sha3"), imp("example.com/sha256x", "sha256x")],
    forbid=["SHA-256", "SHA-224"]))

GROUPS.append(Group(L, "go-sha512", "crypto/sha512 (SHA-384, SHA-512/224, SHA-512/256 are separate)", [imp("crypto/sha512")], [
    GB("crypto/sha512", "Sum512", "hash", "SHA-512"),
    GB("crypto/sha512", "Sum384", "hash", "SHA-384"),
    GB("crypto/sha512", "Sum512_224", "hash", "SHA-512/224"),
    GB("crypto/sha512", "Sum512_256", "hash", "SHA-512/256"),
    GB("crypto/sha512", "New", "hash", "SHA-512", a="", lhs="h := "),
    GB("crypto/sha512", "New384", "hash", "SHA-384", a="", lhs="h := "),
    GB("crypto/sha512", "New512_224", "hash", "SHA-512/224", a="", lhs="h := "),
    GB("crypto/sha512", "New512_256", "hash", "SHA-512/256", a="", lhs="h := "),
], neg=[
    ("_ = sha256.Sum256(d)", [("crypto/sha256", "crypto/sha256.Sum256", "SHA-256")]),
    ("_ = sha3.Sum512(d)", [("crypto/sha3", "crypto/sha3.Sum512", "SHA3-512")]),
    ("_ = sha512.Sum512_255(d)", []),
], neg_imports=[imp("crypto/sha256"), imp("crypto/sha3"), imp("crypto/sha512")],
    forbid=["SHA-512", "SHA-384", "SHA-512/224", "SHA-512/256"]))

GROUPS.append(Group(L, "go-sha3-stdlib", "crypto/sha3 (SHA3 is not SHA-2)", [imp("crypto/sha3")], [
    GB("crypto/sha3", "Sum224", "hash", "SHA3-224"),
    GB("crypto/sha3", "Sum256", "hash", "SHA3-256"),
    GB("crypto/sha3", "Sum384", "hash", "SHA3-384"),
    GB("crypto/sha3", "Sum512", "hash", "SHA3-512"),
    GB("crypto/sha3", "New224", "hash", "SHA3-224", a="", lhs="h := "),
    GB("crypto/sha3", "New256", "hash", "SHA3-256", a="", lhs="h := "),
    GB("crypto/sha3", "New384", "hash", "SHA3-384", a="", lhs="h := "),
    GB("crypto/sha3", "New512", "hash", "SHA3-512", a="", lhs="h := "),
    GB("crypto/sha3", "SumSHAKE128", "hash", "SHAKE128", a="d, 32"),
    GB("crypto/sha3", "SumSHAKE256", "hash", "SHAKE256", a="d, 64"),
    GB("crypto/sha3", "NewSHAKE128", "hash", "SHAKE128", a="", lhs="h := "),
    GB("crypto/sha3", "NewSHAKE256", "hash", "SHAKE256", a="", lhs="h := "),
    GB("crypto/sha3", "NewCSHAKE128", "hash", "cSHAKE128", a="n, s", lhs="h := "),
    GB("crypto/sha3", "NewCSHAKE256", "hash", "cSHAKE256", a="n, s", lhs="h := "),
], neg=[
    ("_ = sha256.Sum256(d)", [("crypto/sha256", "crypto/sha256.Sum256", "SHA-256")]),
    ("_ = sha512.Sum512(d)", [("crypto/sha512", "crypto/sha512.Sum512", "SHA-512")]),
    ("_ = sha3.Sum1(d)", []),
], neg_imports=[imp("crypto/sha256"), imp("crypto/sha512"), imp("crypto/sha3")],
    forbid=["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"]))

GROUPS.append(Group(L, "go-xcrypto-sha3", "golang.org/x/crypto/sha3 (module-path import)", [imp("golang.org/x/crypto/sha3", "xsha3")], [
    GB("golang.org/x/crypto/sha3", "Sum224", "hash", "SHA3-224", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "Sum256", "hash", "SHA3-256", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "Sum384", "hash", "SHA3-384", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "Sum512", "hash", "SHA3-512", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "New224", "hash", "SHA3-224", a="", lhs="h := ", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "New256", "hash", "SHA3-256", a="", lhs="h := ", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "New384", "hash", "SHA3-384", a="", lhs="h := ", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "New512", "hash", "SHA3-512", a="", lhs="h := ", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "ShakeSum128", "hash", "SHAKE128", a="out, d", lhs="", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "ShakeSum256", "hash", "SHAKE256", a="out, d", lhs="", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "NewShake128", "hash", "SHAKE128", a="", lhs="h := ", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "NewShake256", "hash", "SHAKE256", a="", lhs="h := ", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "NewCShake128", "hash", "cSHAKE128", a="n, s", lhs="h := ", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "NewCShake256", "hash", "cSHAKE256", a="n, s", lhs="h := ", al="xsha3"),
    GB("golang.org/x/crypto/sha3", "NewLegacyKeccak256", "hash", "Keccak-256", a="", lhs="h := ", al="xsha3",
       notes="Original Keccak padding, not SHA3-256."),
    GB("golang.org/x/crypto/sha3", "NewLegacyKeccak512", "hash", "Keccak-512", a="", lhs="h := ", al="xsha3",
       notes="Original Keccak padding, not SHA3-512."),
], neg=[
    ("_ = sha256.Sum256(d)", [("crypto/sha256", "crypto/sha256.Sum256", "SHA-256")]),
    ("_ = sha3.Sum256(d)", [("crypto/sha3", "crypto/sha3.Sum256", "SHA3-256")]),
    ("_ = xsha3.NewLegacyKeccak384(d)", []),
], neg_imports=[imp("crypto/sha256"), imp("crypto/sha3"), imp("golang.org/x/crypto/sha3", "xsha3")],
    forbid=["Keccak-256", "Keccak-512"]))

GROUPS.append(Group(L, "go-xcrypto-hashes", "x/crypto md4, ripemd160, blake2b, blake2s", [
    imp("golang.org/x/crypto/md4"), imp("golang.org/x/crypto/ripemd160"),
    imp("golang.org/x/crypto/blake2b"), imp("golang.org/x/crypto/blake2s")], [
    GB("golang.org/x/crypto/md4", "New", "hash", "MD4", a="", lhs="h := "),
    GB("golang.org/x/crypto/ripemd160", "New", "hash", "RIPEMD-160", a="", lhs="h := "),
    GB("golang.org/x/crypto/blake2b", "Sum256", "hash", "BLAKE2b"),
    GB("golang.org/x/crypto/blake2b", "Sum384", "hash", "BLAKE2b"),
    GB("golang.org/x/crypto/blake2b", "Sum512", "hash", "BLAKE2b"),
    GB("golang.org/x/crypto/blake2b", "New256", "hash", "BLAKE2b", a="nil", lhs="h, _ := "),
    GB("golang.org/x/crypto/blake2b", "New384", "hash", "BLAKE2b", a="nil", lhs="h, _ := "),
    GB("golang.org/x/crypto/blake2b", "New512", "hash", "BLAKE2b", a="nil", lhs="h, _ := "),
    GB("golang.org/x/crypto/blake2b", "New", "hash", "BLAKE2b", a="32, nil", lhs="h, _ := "),
    GB("golang.org/x/crypto/blake2s", "Sum256", "hash", "BLAKE2s"),
    GB("golang.org/x/crypto/blake2s", "New256", "hash", "BLAKE2s", a="nil", lhs="h, _ := "),
], neg=[
    ("_ = blake2b.Sum255(d)", []),
    ("_ = blake3.Sum256(d)", []),
    ("h := md5.New()", [("crypto/md5", "crypto/md5.New", "MD5")]),
], neg_imports=[imp("crypto/md5"), imp("example.com/blake3", "blake3"), imp("golang.org/x/crypto/blake2b")],
    forbid=["MD4", "BLAKE3"]))

# ------------------------------------------------------- symmetric
GROUPS.append(Group(L, "go-block-ciphers", "aes, des, rc4, blowfish constructors", [
    imp("crypto/aes"), imp("crypto/des"), imp("crypto/rc4"), imp("golang.org/x/crypto/blowfish")], [
    GB("crypto/aes", "NewCipher", "encrypt", "AES", a="key", lhs="b, _ := ",
       notes="Key size is len(key) and is not a literal; no key-bits rule."),
    GB("crypto/des", "NewCipher", "encrypt", "DES", a="key", lhs="b, _ := "),
    GB("crypto/des", "NewTripleDESCipher", "encrypt", "3DES", a="key", lhs="b, _ := "),
    GB("crypto/rc4", "NewCipher", "encrypt", "RC4", a="key", lhs="c, _ := "),
    GB("golang.org/x/crypto/blowfish", "NewCipher", "encrypt", "Blowfish", a="key", lhs="c, _ := "),
    GB("golang.org/x/crypto/blowfish", "NewSaltedCipher", "encrypt", "Blowfish", a="key, salt", lhs="c, _ := "),
], neg=[
    ("b, _ := aes.NewCipherGCM(key)", []),
    ("b, _ := des.NewCipher3(key)", []),
    ("c, _ := rc5.NewCipher(key)", []),
], neg_imports=[imp("crypto/aes"), imp("crypto/des"), imp("example.com/rc5", "rc5")],
    forbid=["AES", "DES", "3DES", "RC4"]))

GROUPS.append(Group(L, "go-cipher-modes", "crypto/cipher mode constructors", [imp("crypto/cipher")], [
    GB("crypto/cipher", "NewGCM", "encrypt", "GCM", a="b", lhs="g, _ := ",
       notes="Mode only: the block cipher comes from the aes/des constructor in the same function."),
    GB("crypto/cipher", "NewGCMWithNonceSize", "encrypt", "GCM", a="b, 16", lhs="g, _ := ",
       params=[(1, "nonce-bytes")]),
    GB("crypto/cipher", "NewGCMWithTagSize", "encrypt", "GCM", a="b, 12", lhs="g, _ := ",
       notes="The tag size argument is in bytes; the schema has no tag-bytes kind, so no params rule."),
    GB("crypto/cipher", "NewGCMWithRandomNonce", "encrypt", "GCM", a="b", lhs="g, _ := "),
    GB("crypto/cipher", "NewCBCEncrypter", "encrypt", "CBC", a="b, iv", lhs="m := "),
    GB("crypto/cipher", "NewCBCDecrypter", "encrypt", "CBC", a="b, iv", lhs="m := "),
    GB("crypto/cipher", "NewCFBEncrypter", "encrypt", "CFB", a="b, iv", lhs="s := "),
    GB("crypto/cipher", "NewCFBDecrypter", "encrypt", "CFB", a="b, iv", lhs="s := "),
    GB("crypto/cipher", "NewCTR", "encrypt", "CTR", a="b, iv", lhs="s := "),
    GB("crypto/cipher", "NewOFB", "encrypt", "OFB", a="b, iv", lhs="s := "),
], neg=[
    ("g, _ := cipher.NewGCMSIV(b)", []),
    ("m := cipher.NewECBEncrypter(b)", []),
    ("m := cipherx.NewCBCEncrypter(b, iv)", []),
], neg_imports=[imp("crypto/cipher"), imp("example.com/cipherx", "cipherx")],
    forbid=["GCM", "CBC", "CTR"]))

GROUPS.append(Group(L, "go-xcrypto-chacha", "x/crypto chacha20poly1305 and chacha20", [
    imp("golang.org/x/crypto/chacha20poly1305"), imp("golang.org/x/crypto/chacha20")], [
    GB("golang.org/x/crypto/chacha20poly1305", "New", "encrypt", "ChaCha20-Poly1305", a="key", lhs="a, _ := "),
    GB("golang.org/x/crypto/chacha20poly1305", "NewX", "encrypt", "XChaCha20-Poly1305", a="key", lhs="a, _ := ",
       notes="Extended-nonce variant (24-byte nonce); not the same construction as New."),
    GB("golang.org/x/crypto/chacha20", "NewUnauthenticatedCipher", "encrypt", "ChaCha20", a="key, nonce", lhs="c, _ := ",
       notes="A 24-byte nonce selects XChaCha20; the nonce length is not a literal here."),
], neg=[
    ("a, _ := chacha20poly1305.NewY(key)", []),
    ("a, _ := chacha8.New(key)", []),
], neg_imports=[imp("golang.org/x/crypto/chacha20poly1305"), imp("example.com/chacha8", "chacha8")],
    forbid=["ChaCha20-Poly1305", "XChaCha20-Poly1305", "ChaCha20"]))

# ------------------------------------------------------- asymmetric
GROUPS.append(Group(L, "go-rsa", "crypto/rsa", [imp("crypto/rsa")], [
    GB("crypto/rsa", "GenerateKey", "encrypt", "RSA", a="r, 2048", lhs="k, _ := ", params=[(1, "key-bits")],
       notes="Role is a default: the key may be used for encryption or signing."),
    GB("crypto/rsa", "GenerateMultiPrimeKey", "encrypt", "RSA", a="r, 3, 2048", lhs="k, _ := ", params=[(2, "key-bits")],
       notes="Deprecated in the Go docs."),
    GB("crypto/rsa", "EncryptPKCS1v15", "encrypt", "RSAES-PKCS1-v1_5", a="r, pub, m", lhs="c, _ := "),
    GB("crypto/rsa", "DecryptPKCS1v15", "encrypt", "RSAES-PKCS1-v1_5", a="r, priv, c", lhs="m, _ := "),
    GB("crypto/rsa", "DecryptPKCS1v15SessionKey", "encrypt", "RSAES-PKCS1-v1_5", a="r, priv, c, key", lhs="_ = "),
    GB("crypto/rsa", "EncryptOAEP", "encrypt", "RSAES-OAEP", a="h, r, pub, m, nil", lhs="c, _ := ",
       notes="Hash is argument 0 (hash.Hash value). A nested sha256.New() is its own call observation."),
    GB("crypto/rsa", "EncryptOAEPWithOptions", "encrypt", "RSAES-OAEP", a="r, pub, m, opts", lhs="c, _ := "),
    GB("crypto/rsa", "DecryptOAEP", "encrypt", "RSAES-OAEP", a="h, r, priv, c, nil", lhs="m, _ := "),
    GB("crypto/rsa", "SignPKCS1v15", "sign", "RSASSA-PKCS1-v1_5", a="r, priv, crypto.SHA256, hashed", lhs="s, _ := ",
       params=[(2, "hash")], notes="Hash argument is a crypto.Hash constant (identifier), not a name string."),
    GB("crypto/rsa", "VerifyPKCS1v15", "sign", "RSASSA-PKCS1-v1_5", a="pub, crypto.SHA256, hashed, sig", lhs="err := ",
       params=[(1, "hash")]),
    GB("crypto/rsa", "SignPSS", "sign", "RSASSA-PSS", a="r, priv, crypto.SHA256, digest, nil", lhs="s, _ := ",
       params=[(2, "hash")]),
    GB("crypto/rsa", "VerifyPSS", "sign", "RSASSA-PSS", a="pub, crypto.SHA256, digest, sig, nil", lhs="err := ",
       params=[(1, "hash")]),
], neg=[
    ("k, _ := rsa.GenerateKeyPair(r, 2048)", []),
    ("s, err := ecdsa.SignASN1(r, priv, h)", [("crypto/ecdsa", "crypto/ecdsa.SignASN1", "ECDSA")]),
    ("k, _ := rsax.GenerateKey(r, 2048)", []),
], neg_imports=[imp("crypto/rsa"), imp("crypto/ecdsa"), imp("example.com/rsax", "rsax")],
    forbid=["RSA", "RSAES-OAEP", "RSAES-PKCS1-v1_5", "RSASSA-PSS", "RSASSA-PKCS1-v1_5"]))

GROUPS.append(Group(L, "go-ecdsa", "crypto/ecdsa", [imp("crypto/ecdsa")], [
    GB("crypto/ecdsa", "GenerateKey", "sign", "ECDSA", a="c, r", lhs="k, _ := ",
       notes="Curve is argument 0 (a call such as elliptic.P256(), its own observation)."),
    GB("crypto/ecdsa", "SignASN1", "sign", "ECDSA", a="r, priv, h", lhs="s, _ := "),
    GB("crypto/ecdsa", "Sign", "sign", "ECDSA", a="r, priv, h", lhs="x, y, _ := "),
    GB("crypto/ecdsa", "VerifyASN1", "sign", "ECDSA", a="pub, h, sig", lhs="ok := "),
    GB("crypto/ecdsa", "Verify", "sign", "ECDSA", a="pub, h, x, y", lhs="ok := "),
], neg=[
    ("k, _, _ := ed25519.GenerateKey(r)", [("crypto/ed25519", "crypto/ed25519.GenerateKey", "Ed25519")]),
    ("s, _ := ecdsa.SignASN2(r, priv, h)", []),
], neg_imports=[imp("crypto/ecdsa"), imp("crypto/ed25519")], forbid=["ECDSA"]))

GROUPS.append(Group(L, "go-ed25519", "crypto/ed25519", [imp("crypto/ed25519")], [
    GB("crypto/ed25519", "GenerateKey", "sign", "Ed25519", a="r", lhs="pub, priv, _ := "),
    GB("crypto/ed25519", "Sign", "sign", "Ed25519", a="priv, m", lhs="s := "),
    GB("crypto/ed25519", "Verify", "sign", "Ed25519", a="pub, m, sig", lhs="ok := "),
    GB("crypto/ed25519", "VerifyWithOptions", "sign", "Ed25519", a="pub, m, sig, opts", lhs="err := "),
    GB("crypto/ed25519", "NewKeyFromSeed", "sign", "Ed25519", a="seed", lhs="priv := "),
], neg=[
    ("s, _ := ecdsa.SignASN1(r, priv, h)", [("crypto/ecdsa", "crypto/ecdsa.SignASN1", "ECDSA")]),
    ("k := ed448.NewKeyFromSeed(seed)", []),
], neg_imports=[imp("crypto/ed25519"), imp("crypto/ecdsa"), imp("example.com/ed448", "ed448")], forbid=["Ed25519"]))

GROUPS.append(Group(L, "go-dsa", "crypto/dsa (deprecated package)", [imp("crypto/dsa")], [
    GB("crypto/dsa", "GenerateKey", "sign", "DSA", a="priv, r", lhs="err := "),
    GB("crypto/dsa", "GenerateParameters", "sign", "DSA", a="params, r, dsa.L2048N256", lhs="err := "),
    GB("crypto/dsa", "Sign", "sign", "DSA", a="r, priv, h", lhs="x, y, _ := "),
    GB("crypto/dsa", "Verify", "sign", "DSA", a="pub, h, x, y", lhs="ok := "),
], neg=[
    ("ok := ecdsa.Verify(pub, h, x, y)", [("crypto/ecdsa", "crypto/ecdsa.Verify", "ECDSA")]),
    ("err := dsa.GenerateKeys(priv, r)", []),
], neg_imports=[imp("crypto/dsa"), imp("crypto/ecdsa")], forbid=["DSA"]))

GROUPS.append(Group(L, "go-elliptic", "crypto/elliptic curve constructors", [imp("crypto/elliptic")], [
    GB("crypto/elliptic", "P224", "key-agree", "P-224", a="", lhs="c := ",
       notes="Curve selection; the role depends on the consuming call (ecdsa or ecdh)."),
    GB("crypto/elliptic", "P256", "key-agree", "P-256", a="", lhs="c := ",
       notes="Curve selection; the role depends on the consuming call (ecdsa or ecdh)."),
    GB("crypto/elliptic", "P384", "key-agree", "P-384", a="", lhs="c := ",
       notes="Curve selection; the role depends on the consuming call (ecdsa or ecdh)."),
    GB("crypto/elliptic", "P521", "key-agree", "P-521", a="", lhs="c := ",
       notes="Curve selection; the role depends on the consuming call (ecdsa or ecdh)."),
], neg=[
    ("c := elliptic.P255()", []),
    ("c := ecdh.P256()", [("crypto/ecdh", "crypto/ecdh.P256", "P-256")]),
], neg_imports=[imp("crypto/elliptic"), imp("crypto/ecdh")], forbid=["P-224", "P-384", "P-521"]))

GROUPS.append(Group(L, "go-ecdh", "crypto/ecdh curve constructors", [imp("crypto/ecdh")], [
    GB("crypto/ecdh", "P256", "key-agree", "P-256", a="", lhs="c := "),
    GB("crypto/ecdh", "P384", "key-agree", "P-384", a="", lhs="c := "),
    GB("crypto/ecdh", "P521", "key-agree", "P-521", a="", lhs="c := "),
    GB("crypto/ecdh", "X25519", "key-agree", "X25519", a="", lhs="c := "),
], neg=[
    ("c := ecdh.X448()", []),
    ("c := elliptic.P384()", [("crypto/elliptic", "crypto/elliptic.P384", "P-384")]),
], neg_imports=[imp("crypto/ecdh"), imp("crypto/elliptic")], forbid=["P-256", "P-521", "X25519"]))

GROUPS.append(Group(L, "go-xcrypto-curve25519", "x/crypto curve25519", [imp("golang.org/x/crypto/curve25519")], [
    GB("golang.org/x/crypto/curve25519", "X25519", "key-agree", "X25519", a="scalar, point", lhs="k, _ := "),
    GB("golang.org/x/crypto/curve25519", "ScalarMult", "key-agree", "X25519", a="&dst, &scalar, &point", lhs="",
       notes="Deprecated in the Go docs; still X25519."),
    GB("golang.org/x/crypto/curve25519", "ScalarBaseMult", "key-agree", "X25519", a="&dst, &scalar", lhs=""),
], neg=[
    ("k, _ := curve448.X448(scalar, point)", []),
    ("k, _ := curve25519.X25519X(scalar, point)", []),
], neg_imports=[imp("golang.org/x/crypto/curve25519"), imp("example.com/curve448", "curve448")], forbid=["X25519"]))

GROUPS.append(Group(L, "go-mlkem", "crypto/mlkem", [imp("crypto/mlkem")], [
    GB("crypto/mlkem", "GenerateKey768", "key-agree", "ML-KEM-768", a="", lhs="k, _ := "),
    GB("crypto/mlkem", "GenerateKey1024", "key-agree", "ML-KEM-1024", a="", lhs="k, _ := "),
    GB("crypto/mlkem", "NewDecapsulationKey768", "key-agree", "ML-KEM-768", a="seed", lhs="k, _ := "),
    GB("crypto/mlkem", "NewDecapsulationKey1024", "key-agree", "ML-KEM-1024", a="seed", lhs="k, _ := "),
    GB("crypto/mlkem", "NewEncapsulationKey768", "key-agree", "ML-KEM-768", a="b", lhs="k, _ := "),
    GB("crypto/mlkem", "NewEncapsulationKey1024", "key-agree", "ML-KEM-1024", a="b", lhs="k, _ := "),
], neg=[
    ("k, _ := mlkem.GenerateKey512()", []),
    ("k, _ := kyber.GenerateKey768()", []),
], neg_imports=[imp("crypto/mlkem"), imp("example.com/kyber", "kyber")], forbid=["ML-KEM-768", "ML-KEM-1024"]))

# ---------------------------------------------------- mac and kdf
GROUPS.append(Group(L, "go-hmac", "crypto/hmac", [imp("crypto/hmac")], [
    GB("crypto/hmac", "New", "mac", "HMAC", a="h, key", lhs="m := ", params=[(0, "hash")],
       notes="Hash is a constructor value such as sha256.New (an identifier), not a name string."),
], neg=[
    ("ok := hmac.Equal(a, b)", []),
    ("m := hmacx.New(h, key)", []),
], neg_imports=[imp("crypto/hmac"), imp("example.com/hmacx", "hmacx")], forbid=["HMAC"]))

GROUPS.append(Group(L, "go-kdf-stdlib", "crypto/pbkdf2 and crypto/hkdf (standard library)", [imp("crypto/pbkdf2"), imp("crypto/hkdf")], [
    GB("crypto/pbkdf2", "Key", "kdf", "PBKDF2", a="h, pw, salt, 600000, 32", lhs="k, _ := ",
       params=[(0, "hash"), (3, "iterations"), (4, "output-bytes")]),
    GB("crypto/hkdf", "Key", "kdf", "HKDF", a="h, secret, salt, info, 32", lhs="k, _ := ",
       params=[(0, "hash"), (4, "output-bytes")]),
    GB("crypto/hkdf", "Extract", "kdf", "HKDF", a="h, secret, salt", lhs="k, _ := ", params=[(0, "hash")]),
    GB("crypto/hkdf", "Expand", "kdf", "HKDF", a="h, prk, info, 32", lhs="k, _ := ", params=[(0, "hash")]),
], neg=[
    ("k, _ := pbkdf2.Key2(h, pw, salt, 1, 32)", []),
    ("k := scrypt.Key(pw, salt, 1<<15, 8, 1, 32)", []),
], neg_imports=[imp("crypto/pbkdf2"), imp("example.com/scrypt", "scrypt")], forbid=["PBKDF2", "HKDF"]))

GROUPS.append(Group(L, "go-xcrypto-kdf", "x/crypto pbkdf2, hkdf, scrypt, argon2, bcrypt", [
    imp("golang.org/x/crypto/pbkdf2"), imp("golang.org/x/crypto/hkdf"), imp("golang.org/x/crypto/scrypt"),
    imp("golang.org/x/crypto/argon2"), imp("golang.org/x/crypto/bcrypt")], [
    GB("golang.org/x/crypto/pbkdf2", "Key", "kdf", "PBKDF2", a="pw, salt, 600000, 32, h", lhs="k := ",
       params=[(2, "iterations"), (3, "output-bytes"), (4, "hash")]),
    GB("golang.org/x/crypto/hkdf", "New", "kdf", "HKDF", a="h, secret, salt, info", lhs="r := ", params=[(0, "hash")]),
    GB("golang.org/x/crypto/hkdf", "Extract", "kdf", "HKDF", a="h, secret, salt", lhs="k := ", params=[(0, "hash")]),
    GB("golang.org/x/crypto/hkdf", "Expand", "kdf", "HKDF", a="h, prk, info", lhs="r := ", params=[(0, "hash")]),
    GB("golang.org/x/crypto/scrypt", "Key", "kdf", "scrypt", a="pw, salt, 32768, 8, 1, 32", lhs="k, _ := ",
       params=[(2, "cost"), (4, "parallelism"), (5, "output-bytes")],
       notes="N is the CPU/memory cost (argument 2) and is mapped to cost."),
    GB("golang.org/x/crypto/argon2", "Key", "kdf", "Argon2i", a="pw, salt, 3, 65536, 4, 32", lhs="k := ",
       params=[(2, "iterations"), (3, "memory-kib"), (4, "parallelism"), (5, "output-bytes")],
       notes="argon2.Key is Argon2i; IDKey is Argon2id."),
    GB("golang.org/x/crypto/argon2", "IDKey", "kdf", "Argon2id", a="pw, salt, 3, 65536, 4, 32", lhs="k := ",
       params=[(2, "iterations"), (3, "memory-kib"), (4, "parallelism"), (5, "output-bytes")]),
    GB("golang.org/x/crypto/bcrypt", "GenerateFromPassword", "kdf", "bcrypt", a="pw, 12", lhs="h, _ := ",
       params=[(1, "cost")]),
    GB("golang.org/x/crypto/bcrypt", "CompareHashAndPassword", "kdf", "bcrypt", a="hash, pw", lhs="err := "),
], neg=[
    ("k := argon2.Key2(pw, salt, 3, 65536, 4, 32)", []),
    ("h, _ := bcrypt2.GenerateFromPassword(pw, 12)", []),
    ("k, _ := scrypt.Key3(pw, salt, 1, 1, 1, 32)", []),
], neg_imports=[imp("golang.org/x/crypto/argon2"), imp("golang.org/x/crypto/scrypt"), imp("example.com/bcrypt2", "bcrypt2")],
    forbid=["Argon2i", "Argon2id", "scrypt", "bcrypt"]))

# ---------------------------------------------------------- rng
GROUPS.append(Group(L, "go-crypto-rand", "crypto/rand (the CSPRNG)", [imp("crypto/rand")], [
    GB("crypto/rand", "Read", "rng", "OS-CSPRNG", a="b", lhs="_, _ = "),
    GB("crypto/rand", "Int", "rng", "OS-CSPRNG", a="rand.Reader, max", lhs="n, _ := "),
    GB("crypto/rand", "Prime", "rng", "OS-CSPRNG", a="rand.Reader, 2048", lhs="p, _ := "),
    GB("crypto/rand", "Text", "rng", "OS-CSPRNG", a="", lhs="t := "),
], neg=[
    ("_, _ = mrand.Read(b)", [("math/rand", "math/rand.Read", "math/rand")]),
    ("n := mrand.Int()", [("math/rand", "math/rand.Int", "math/rand")]),
    ("_, _ = rand.Reader.Read(b)", []),
], neg_imports=[imp("crypto/rand"), imp("math/rand", "mrand")], forbid=["OS-CSPRNG"]))

mr_fns = [("Int", ""), ("Intn", "10"), ("Int31", ""), ("Int31n", "10"), ("Int63", ""), ("Int63n", "10"),
          ("Uint32", ""), ("Uint64", ""), ("Float32", ""), ("Float64", ""), ("ExpFloat64", ""), ("NormFloat64", ""),
          ("Perm", "10"), ("Shuffle", "n, swap"), ("Seed", "42"), ("NewSource", "42")]
mrb = [GB("math/rand", n, "rng", "math/rand", a=a, lhs="" if n in ("Shuffle", "Seed") else "x := ") for n, a in mr_fns]
mrb.append(GB("math/rand", "Read", "rng", "math/rand", a="b", lhs="_, _ = "))
mrb.append(GB("math/rand", "New", "rng", "math/rand", a="src", lhs="r := "))
GROUPS.append(Group(L, "go-math-rand", "math/rand (not suitable for security)", [imp("math/rand")], mrb, neg=[
    ("_, _ = crand.Read(b)", [("crypto/rand", "crypto/rand.Read", "OS-CSPRNG")]),
    ("n := rand.Intx()", []),
    ("n := randv2.IntN(10)", [("math/rand/v2", "math/rand/v2.IntN", "math/rand")]),
], neg_imports=[imp("math/rand"), imp("crypto/rand", "crand"), imp("math/rand/v2", "randv2")], forbid=[]))

mr2 = [("Int", ""), ("IntN", "10"), ("Int32", ""), ("Int32N", "10"), ("Int64", ""), ("Int64N", "10"),
       ("Uint", ""), ("UintN", "10"), ("Uint32", ""), ("Uint32N", "10"), ("Uint64", ""), ("Uint64N", "10"),
       ("Float32", ""), ("Float64", ""), ("ExpFloat64", ""), ("NormFloat64", ""), ("Perm", "10"), ("N", "10"),
       ("Shuffle", "n, swap")]
mr2b = [GB("math/rand/v2", n, "rng", "math/rand", a=a, lhs="" if n == "Shuffle" else "x := ",
           notes="Top-level functions; the docs say the package is not for security-sensitive work.") for n, a in mr2]
GROUPS.append(Group(L, "go-math-rand-v2", "math/rand/v2", [imp("math/rand/v2", "rand")], mr2b, neg=[
    ("_, _ = crand.Read(b)", [("crypto/rand", "crypto/rand.Read", "OS-CSPRNG")]),
    ("n := rand.IntM(10)", []),
], neg_imports=[imp("math/rand/v2", "rand"), imp("crypto/rand", "crand")], forbid=[]))

# ------------------------------------------------------------- tls, x509
tls_note = "Composite literal field (config-key observation, Value is the field value as source text). A field set by assignment on a local variable is not qualified by the reader and cannot be bound."


def tlscfg(name, ver):
    return Binding(L, "crypto/tls", f"crypto/tls.Config.{name}", "encrypt", ef=(0, "protocol"),
                   pos=f"c := &tls.Config{{{name}: tls.{ver}}}", exp={"VersionTLS10": "TLS-1.0"}[ver],
                   notes=tls_note, srcs=["go:crypto/tls"], neg=f"c := &mytls.Config{{{name}: v}}")


GROUPS.append(Group(L, "go-tls-config", "crypto/tls Config version fields", [imp("crypto/tls")], [
    tlscfg("MinVersion", "VersionTLS10"),
    tlscfg("MaxVersion", "VersionTLS10"),
], neg=[
    ("c := &mytls.Config{MinVersion: tls.VersionTLS10}", []),
    ("c := &tls.Config{MinVersions: tls.VersionTLS10}", []),
    ("c := &tls.Config{ServerName: \"MinVersion\"}", []),
], neg_imports=[imp("crypto/tls"), imp("example.com/mytls", "mytls")], forbid=["TLS-1.0"]))

x5 = "go:crypto/x509"
GROUPS.append(Group(L, "go-x509-keys", "crypto/x509 key encoding", [imp("crypto/x509")], [
    GB("crypto/x509", "ParsePKCS1PrivateKey", "encrypt", "RSA", a="der", lhs="k, _ := ", src=x5),
    GB("crypto/x509", "MarshalPKCS1PrivateKey", "encrypt", "RSA", a="k", lhs="b := ", src=x5),
    GB("crypto/x509", "ParsePKCS1PublicKey", "encrypt", "RSA", a="der", lhs="k, _ := ", src=x5),
    GB("crypto/x509", "MarshalPKCS1PublicKey", "encrypt", "RSA", a="k", lhs="b := ", src=x5),
    GB("crypto/x509", "ParseECPrivateKey", "sign", "ECC", a="der", lhs="k, _ := ", src=x5),
    GB("crypto/x509", "MarshalECPrivateKey", "sign", "ECC", a="k", lhs="b, _ := ", src=x5),
], neg=[
    ("k, _ := x509.ParsePKCS8PrivateKey(der)", []),
    ("k, _ := x509.ParsePKCS1PrivateKeys(der)", []),
], neg_imports=[imp("crypto/x509")], forbid=["RSA", "ECC"]))

# ---------------------------------------------------------- imports
IMPORTS = [
    ("crypto/md5", "MD5", "hash"), ("crypto/sha1", "SHA-1", "hash"), ("crypto/sha256", "SHA-2", "hash"),
    ("crypto/sha512", "SHA-2", "hash"), ("crypto/sha3", "SHA-3", "hash"), ("crypto/des", "DES", "encrypt"),
    ("crypto/rc4", "RC4", "encrypt"), ("crypto/aes", "AES", "encrypt"), ("crypto/rsa", "RSA", "encrypt"),
    ("crypto/ecdsa", "ECDSA", "sign"), ("crypto/ed25519", "Ed25519", "sign"), ("crypto/ecdh", "ECDH", "key-agree"),
    ("crypto/dsa", "DSA", "sign"), ("crypto/hmac", "HMAC", "mac"), ("crypto/mlkem", "ML-KEM", "key-agree"),
    ("crypto/pbkdf2", "PBKDF2", "kdf"), ("crypto/hkdf", "HKDF", "kdf"), ("crypto/rand", "OS-CSPRNG", "rng"),
    ("math/rand", "math/rand", "rng"), ("math/rand/v2", "math/rand", "rng"),
    ("golang.org/x/crypto/bcrypt", "bcrypt", "kdf"), ("golang.org/x/crypto/scrypt", "scrypt", "kdf"),
    ("golang.org/x/crypto/argon2", "Argon2", "kdf"), ("golang.org/x/crypto/pbkdf2", "PBKDF2", "kdf"),
    ("golang.org/x/crypto/hkdf", "HKDF", "kdf"), ("golang.org/x/crypto/chacha20poly1305", "ChaCha20-Poly1305", "encrypt"),
    ("golang.org/x/crypto/chacha20", "ChaCha20", "encrypt"), ("golang.org/x/crypto/blowfish", "Blowfish", "encrypt"),
    ("golang.org/x/crypto/md4", "MD4", "hash"), ("golang.org/x/crypto/ripemd160", "RIPEMD-160", "hash"),
    ("golang.org/x/crypto/blake2b", "BLAKE2b", "hash"), ("golang.org/x/crypto/blake2s", "BLAKE2s", "hash"),
    ("golang.org/x/crypto/curve25519", "X25519", "key-agree"), ("golang.org/x/crypto/sha3", "SHA-3", "hash"),
]
notes_imp = {
    "crypto/sha256": "Import only: the package holds SHA-256 and SHA-224, so the SHA-2 family entity is used.",
    "crypto/sha512": "Import only: the package holds SHA-512, SHA-384, SHA-512/224 and SHA-512/256, so the SHA-2 family entity is used.",
    "crypto/des": "Import only: the package holds DES and 3DES; the call bindings tell them apart.",
    "golang.org/x/crypto/argon2": "Import only: Key is Argon2i and IDKey is Argon2id; the family entity is used.",
}
GROUPS.append(Group(L, "go-imports", "import of a crypto package (mentioned)", [], [
    GI(p, e, r, notes=notes_imp.get(p, "Import only (evidence mentioned).")) for p, e, r in IMPORTS
], neg=[
    ("", []),
], neg_imports=[imp("crypto/subtle"), imp("crypto/x509"), imp("crypto"), imp("hash/fnv"),
                imp("example.com/crypto/md5", "fake1"), imp("crypto/md5x", "fake2"),
                imp("vendor.example.com/golang.org/x/crypto/bcrypt2", "fake3"),
                imp("golang.org/x/crypto/sha3x", "fake4"), imp("crypto/sha384", "fake5"),
                imp("github.com/someone/crypto/rand", "fake6")],
    forbid=[]))
