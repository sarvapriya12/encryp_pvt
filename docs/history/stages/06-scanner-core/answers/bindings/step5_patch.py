"""Stage 06 step 5: edits to the binding data found necessary by the corpus baseline.

Run from the repository root: python stages/06-scanner-core/answers/bindings/step5_patch.py
then `go run . knowledge lock` and `go run . knowledge check`.
Idempotent. The data files are the source of truth; the generator in
generator/ predates these edits and must not be re-run over them.
"""
import copy
import json
import os

ROOT = os.path.join("data", "knowledge", "bindings")


def load(lang):
    with open(os.path.join(ROOT, lang + ".json"), encoding="utf-8") as f:
        return json.load(f)


def save(lang, doc):
    with open(os.path.join(ROOT, lang + ".json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")


def by_id(doc):
    return {b["id"]: b for b in doc["bindings"]}


def set_params(doc, bid, params, note=None):
    b = by_id(doc)[bid]
    b["params"] = params
    if note is not None:
        b["notes"] = note


# ---- Go ---------------------------------------------------------------
go = load("go")
note_nested = "{} is argument 0 (a nested call such as {}, which is its own observation and is read through its binding)."
for bid in ("go-crypto-rsa-EncryptOAEP", "go-crypto-rsa-DecryptOAEP"):
    if bid in by_id(go):
        set_params(go, bid, [{"arg": 0, "as": "hash"}],
                   "Hash is argument 0 (a hash.Hash value, normally a nested sha256.New() call that is read through its own binding).")
set_params(go, "go-crypto-ecdsa-GenerateKey", [{"arg": 0, "as": "curve", "parse": "curve"}],
           "Curve is argument 0 (a call such as elliptic.P256(), read through its own binding).")
save("go", go)

# ---- Python -----------------------------------------------------------
py = load("python")
ids = by_id(py)
set_params(py, "python-hashlib-pbkdf2-hmac",
           [{"arg": 0, "name": "hash_name", "as": "hash"}, {"arg": 3, "name": "iterations", "as": "iterations"},
            {"arg": 4, "name": "dklen", "as": "output-bytes"}],
           "pbkdf2_hmac(hash_name, password, salt, iterations, dklen=None). Corrected in step 5: the indexes were 2 and 3.")
set_params(py, "python-cryptography-hazmat-primitives-asymmetric-rsa-generate-private-key",
           [{"arg": 1, "name": "key_size", "as": "key-bits"}],
           "key_size is read by keyword or by position 1. Role is a default (encrypt or sign).")
set_params(py, "python-cryptography-hazmat-primitives-asymmetric-padding-OAEP",
           [{"arg": 1, "name": "algorithm", "as": "hash"}],
           "OAEP(mgf, algorithm, label): the hash is the algorithm argument (a nested hashes.SHA256() call, read through its own binding).")
set_params(py, "python-cryptography-hazmat-primitives-asymmetric-ec-generate-private-key",
           [{"arg": 0, "name": "curve", "as": "curve", "parse": "curve"}],
           "Curve is argument 0 or curve= (usually a nested curve constructor call). Role is a default (sign or key-agree); ECC is the family because the call does not say which.")
ec = ids["python-cryptography-hazmat-primitives-asymmetric-ec-generate-private-key"]
ec.pop("entity", None)
ec["entity_candidates"] = ["ECDSA", "ECDH"]
ec["notes"] = ("Curve is argument 0 or curve= (usually a nested curve constructor call). The call makes an EC key that may sign (ECDSA) or agree keys (ECDH); "
               "it does not say which, so the finding is ambiguous with both candidates.")
ids["python-pyjwt-jwt-encode"]["entity_from"] = {"arg": 2, "name": "algorithm", "parse": "jose-alg"}
ids["python-pyjwt-jwt-encode"]["notes"] = "algorithm is read by keyword or by position 2 (HS256 is the default when omitted; an omitted argument is not read)."

if "python-liboqs-oqs-KeyEncapsulation" not in ids:
    src = [{"title": "liboqs-python: KeyEncapsulation and Signature take the algorithm name as their first argument",
            "url": "https://github.com/open-quantum-safe/liboqs-python", "accessed": "2026-12-09", "verify": True}]
    for bid, sym, role, ex, name, code in (
        ("python-liboqs-oqs-KeyEncapsulation", "oqs.KeyEncapsulation", "key-agree", "ML-KEM-768", "alg_name",
         'kem = oqs.KeyEncapsulation("ML-KEM-768")'),
        ("python-liboqs-oqs-Signature", "oqs.Signature", "sign", "ML-DSA-65", "alg_name",
         'sig = oqs.Signature("ML-DSA-65")'),
    ):
        py["bindings"].append({
            "id": bid, "language": "python", "library": "liboqs", "symbol": sym, "role": role,
            "entity_from": {"arg": 0, "name": name, "parse": "name"},
            "tests": {"positive": [{"code": code, "expect": ex}],
                      "negative": [{"code": "lookalike.%s(x)" % sym.split(".")[1], "expect": "none"}]},
            "notes": "The algorithm name is the first argument; liboqs lists the names it was built with. Written from the project README (not read in primary form: verify).",
            "sources": src, "review_by": "2027-06-01"})
save("python", py)

# ---- Java -------------------------------------------------------------
jv = load("java")
ids = by_id(jv)
c = ids["java-javax-crypto-Cipher-getInstance"]
c["default_mode"] = "ECB"
c["notes"] = (c.get("notes", "") + " default_mode: with a bare algorithm name the JCE provider default applies; "
              "the JDK SunJCE provider uses ECB (with PKCS5 padding) for the block ciphers it ships. The scanner reports the mode as assumed, never as written. "
              "Provider-specific (verify).").strip()
c["sources"] = c["sources"] + [{"title": "Java Cryptography Architecture Reference Guide: the Cipher class (transformation without mode and padding uses provider defaults)",
                                "url": "https://docs.oracle.com/en/java/javase/21/security/java-cryptography-architecture-jca-reference-guide.html",
                                "accessed": "2026-12-09", "verify": True}]
ids["java-java-security-KeyPairGenerator-getInstance"]["notes"] += " The size set by initialize(int) is read by the params_only binding java-java-security-KeyPairGenerator-initialize."
ids["java-javax-crypto-KeyGenerator-getInstance"]["notes"] = "The key size set by a later init(int) call is read by the params_only binding java-javax-crypto-KeyGenerator-init."
if "java-java-security-KeyPairGenerator-initialize" not in ids:
    base = ids["java-java-security-KeyPairGenerator-getInstance"]
    for bid, lib, sym, role, ex, code in (
        ("java-java-security-KeyPairGenerator-initialize", "java.security", "java.security.KeyPairGenerator.initialize", "encrypt",
         "RSA", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(2048);"),
        ("java-javax-crypto-KeyGenerator-init", "javax.crypto", "javax.crypto.KeyGenerator.init", "encrypt",
         "AES", "KeyGenerator g = KeyGenerator.getInstance(\"AES\"); g.init(128);"),
    ):
        jv["bindings"].append({
            "id": bid, "language": "java", "library": lib, "symbol": sym, "role": role, "params_only": True,
            "params": [{"arg": 0, "as": "key-bits"}],
            "tests": {"positive": [{"code": code, "expect": ex}],
                      "negative": [{"code": "lookalike.%s(1024);" % sym.rsplit(".", 1)[1], "expect": "none"}]},
            "notes": "Names no algorithm: the scanner applies the size to the earlier getInstance of the same receiver type in the same function (a size that is not an int literal is noted, not read).",
            "sources": copy.deepcopy(base["sources"]), "review_by": "2027-06-01"})
save("java", jv)
print("patched")
