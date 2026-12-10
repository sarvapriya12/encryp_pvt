from common import *

L = "java"
GROUPS = []

JV = {
    "std": S("jv:std", "Java Security Standard Algorithm Names (Java SE 21)", "https://docs.oracle.com/en/java/javase/21/docs/specs/security/standard-names.html"),
    "cipher": S("jv:cipher", "Java SE 21 API: javax.crypto.Cipher", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/Cipher.html"),
    "md": S("jv:md", "Java SE 21 API: java.security.MessageDigest (class page not fetched; algorithm names read in Standard Names)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/MessageDigest.html", True),
    "mac": S("jv:mac", "Java SE 21 API: javax.crypto.Mac (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/Mac.html", True),
    "sig": S("jv:sig", "Java SE 21 API: java.security.Signature (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/Signature.html", True),
    "kpg": S("jv:kpg", "Java SE 21 API: java.security.KeyPairGenerator (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/KeyPairGenerator.html", True),
    "kf": S("jv:kf", "Java SE 21 API: java.security.KeyFactory (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/KeyFactory.html", True),
    "kg": S("jv:kg", "Java SE 21 API: javax.crypto.KeyGenerator (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/KeyGenerator.html", True),
    "ka": S("jv:ka", "Java SE 21 API: javax.crypto.KeyAgreement (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/KeyAgreement.html", True),
    "skf": S("jv:skf", "Java SE 21 API: javax.crypto.SecretKeyFactory (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/SecretKeyFactory.html", True),
    "sks": S("jv:sks", "Java SE 21 API: javax.crypto.spec.SecretKeySpec (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/spec/SecretKeySpec.html", True),
    "gcm": S("jv:gcm", "Java SE 21 API: javax.crypto.spec.GCMParameterSpec (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/spec/GCMParameterSpec.html", True),
    "specs": S("jv:specs", "Java SE 21 API: java.security.spec and javax.crypto.spec parameter classes (not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/spec/package-summary.html", True),
    "sr": S("jv:sr", "Java SE 21 API: java.security.SecureRandom (class page not fetched)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/SecureRandom.html", True),
    "rand": S("jv:rand", "Java SE 21 API: java.util.Random", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/Random.html"),
    "math": S("jv:math", "Java SE 21 API: java.lang.Math (random())", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/Math.html"),
    "ssl": S("jv:ssl", "Java SE 21 API: javax.net.ssl.SSLContext (class page not fetched; protocol names read in Standard Names)", "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/net/ssl/SSLContext.html", True),
    "bc-dig": S("jv:bc-dig", "Bouncy Castle source: crypto/digests directory listing", "https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/digests"),
    "bc-eng": S("jv:bc-eng", "Bouncy Castle source: crypto/engines directory listing", "https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/engines"),
    "bc-mod": S("jv:bc-mod", "Bouncy Castle source: crypto/modes directory listing", "https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/modes"),
    "bc-sig": S("jv:bc-sig", "Bouncy Castle source: crypto/signers directory listing", "https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/signers"),
    "bc-gen": S("jv:bc-gen", "Bouncy Castle source: crypto/generators directory listing", "https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/generators"),
    "bc-mac": S("jv:bc-mac", "Bouncy Castle source: crypto/macs directory listing", "https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/macs"),
    "bc-enc": S("jv:bc-enc", "Bouncy Castle: org.bouncycastle.crypto.encodings and jce.provider (class names from memory, not fetched)", "https://www.bouncycastle.org/documentation/documentation-java/", True),
}


def JB(lib, sym, role, ent=None, ef=None, params=None, code=None, exp=None, src=None, notes="", more=()):
    last = sym.split(".")[-1]
    cls = sym.split(".")[-2] if last[0].islower() else last
    neg = f"lookalike.{cls}.{last}(x);" if last[0].islower() else f"Object o = new lookalike.{last}(x);"
    return Binding(L, lib, sym, role, ent=ent, ef=ef, params=params, pos=code, exp=exp, notes=notes,
                   srcs=[JV[src]], more=more, neg=neg)


def grp(gid, title, imports, bs, neg=(), neg_imports=(), forbid=()):
    GROUPS.append(Group(L, gid, title, imports, bs, neg=neg, neg_imports=neg_imports, forbid=forbid))


def gi(sym, code, role, ent=None, ef=None, **kw):
    return JB(sym.rsplit(".", 2)[0] if False else ".".join(sym.split(".")[:-2]), sym, role, ent=ent, ef=ef, code=code, **kw)


# ---------------------------------------------------------------- JCA factories
grp("java-messagedigest", "MessageDigest.getInstance", ["import java.security.MessageDigest;"], [
    JB("java.security", "java.security.MessageDigest.getInstance", "hash", ef=(0, "name"),
       code='MessageDigest md = MessageDigest.getInstance("SHA-256");', exp="SHA-256", src="md",
       more=[('MessageDigest md = MessageDigest.getInstance("MD5");', "MD5"),
             ('MessageDigest md = MessageDigest.getInstance("SHA-1");', "SHA-1"),
             ('MessageDigest md = MessageDigest.getInstance("SHA3-256");', "SHA3-256"),
             ('MessageDigest md = MessageDigest.getInstance("SHA-512/256");', "SHA-512/256"),
             ('MessageDigest md = MessageDigest.getInstance("SHA-512");', "SHA-512")],
       notes="Algorithm names from the Java Security Standard Algorithm Names page; whole-name lookup only.")],
    neg=[('MessageDigest md = MessageDigest.getInstance("SHA-2-256x");', [("java.security", "java.security.MessageDigest.getInstance", "?")]),
         ('MessageDigest md = MessageDigest.getInstance(algo);', [("java.security", "java.security.MessageDigest.getInstance", "?")]),
         ('boolean b = MessageDigest.isEqual(a, c);', [])],
    forbid=[])

grp("java-cipher", "Cipher.getInstance transformation strings", ["import javax.crypto.Cipher;"], [
    JB("javax.crypto", "javax.crypto.Cipher.getInstance", "encrypt", ef=(0, "transformation"),
       code='Cipher c = Cipher.getInstance("AES/GCM/NoPadding");', exp="AES-GCM", src="cipher",
       more=[('Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");', "AES-ECB"),
             ('Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");', "AES-CBC"),
             ('Cipher c = Cipher.getInstance("AES");', "AES"),
             ('Cipher c = Cipher.getInstance("AES/" + MODE + "/PKCS5Padding");', "AES-CBC"),
             ('Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");', "3DES"),
             ('Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");', "RSAES-PKCS1-v1_5"),
             ('Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");', "RSAES-OAEP"),
             ('Cipher c = Cipher.getInstance("ChaCha20-Poly1305");', "ChaCha20-Poly1305")],
       notes="Whole transformation resolves through entity names; when it does not (DESede/CBC/...) the schema's transformation parse splits on / and resolves the parts. A bare algorithm is a provider default.")],
    neg=[('Cipher c = Cipher.getInstance("AESX/GCM/NoPadding");', [("javax.crypto", "javax.crypto.Cipher.getInstance", "?")]),
         ('Cipher c = Cipher.getInstance(transformation);', [("javax.crypto", "javax.crypto.Cipher.getInstance", "?")]),
         ('Cipher c = Cipher.getInstance("Foo/Bar/Baz");', [("javax.crypto", "javax.crypto.Cipher.getInstance", "?")]),
         ('int m = Cipher.ENCRYPT_MODE;', [])],
    forbid=[])

grp("java-mac", "Mac.getInstance", ["import javax.crypto.Mac;"], [
    JB("javax.crypto", "javax.crypto.Mac.getInstance", "mac", ef=(0, "name"), code='Mac m = Mac.getInstance("HmacSHA256");',
       exp="HMAC-SHA-256", src="mac", more=[('Mac m = Mac.getInstance("HmacSHA1");', "HMAC-SHA-1"),
                                         ('Mac m = Mac.getInstance("HmacMD5");', "HMAC-MD5"),
                                         ('Mac m = Mac.getInstance("HmacSHA512");', "HMAC-SHA-512")])],
    neg=[('Mac m = Mac.getInstance("HmacSHA2");', [("javax.crypto", "javax.crypto.Mac.getInstance", "?")]),
         ('Mac m = Mac.getInstance(name);', [("javax.crypto", "javax.crypto.Mac.getInstance", "?")])], forbid=[])

grp("java-signature", "Signature.getInstance", ["import java.security.Signature;"], [
    JB("java.security", "java.security.Signature.getInstance", "sign", ef=(0, "name"),
       code='Signature s = Signature.getInstance("SHA256withRSA");', exp="SHA256withRSA", src="sig",
       more=[('Signature s = Signature.getInstance("SHA1withRSA");', "SHA1withRSA"),
             ('Signature s = Signature.getInstance("SHA256withECDSA");', "SHA256withECDSA"),
             ('Signature s = Signature.getInstance("Ed25519");', "Ed25519"),
             ('Signature s = Signature.getInstance("ML-DSA");', "ML-DSA"),
             ('Signature s = Signature.getInstance("RSASSA-PSS");', "RSASSA-PSS")],
       notes="Composite names (SHA256withRSA) decompose into hash and signature through the relations table.")],
    neg=[('Signature s = Signature.getInstance("SHA256withRSAX");', [("java.security", "java.security.Signature.getInstance", "?")]),
         ('Signature s = Signature.getInstance(alg);', [("java.security", "java.security.Signature.getInstance", "?")])],
    forbid=[])

grp("java-keygen", "KeyGenerator, KeyPairGenerator, KeyFactory, KeyAgreement", [
    "import javax.crypto.KeyGenerator;", "import java.security.KeyPairGenerator;", "import java.security.KeyFactory;",
    "import javax.crypto.KeyAgreement;"], [
    JB("javax.crypto", "javax.crypto.KeyGenerator.getInstance", "encrypt", ef=(0, "name"),
       code='KeyGenerator g = KeyGenerator.getInstance("AES");', exp="AES", src="kg",
       notes="The key size is set by a later init(int) call; the schema cannot bind a call that has no entity."),
    JB("java.security", "java.security.KeyPairGenerator.getInstance", "encrypt", ef=(0, "name"),
       code='KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");', exp="RSA", src="kpg",
       more=[('KeyPairGenerator g = KeyPairGenerator.getInstance("EC");', "ECC"),
             ('KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519");', "Ed25519"),
             ('KeyPairGenerator g = KeyPairGenerator.getInstance("DiffieHellman");', "DH"),
             ('KeyPairGenerator g = KeyPairGenerator.getInstance("X25519");', "X25519")],
       notes="Role is a default (RSA: encrypt or sign). Key size comes from a later initialize(int) call."),
    JB("java.security", "java.security.KeyFactory.getInstance", "encrypt", ef=(0, "name"),
       code='KeyFactory f = KeyFactory.getInstance("RSA");', exp="RSA", src="kf", more=[('KeyFactory f = KeyFactory.getInstance("EC");', "ECC")]),
    JB("javax.crypto", "javax.crypto.KeyAgreement.getInstance", "key-agree", ef=(0, "name"),
       code='KeyAgreement a = KeyAgreement.getInstance("ECDH");', exp="ECDH", src="ka",
       more=[('KeyAgreement a = KeyAgreement.getInstance("DiffieHellman");', "DH"), ('KeyAgreement a = KeyAgreement.getInstance("X25519");', "X25519")]),
], neg=[('KeyGenerator g = KeyGenerator.getInstance("AES999");', [("javax.crypto", "javax.crypto.KeyGenerator.getInstance", "?")]),
        ('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA2");', [("java.security", "java.security.KeyPairGenerator.getInstance", "?")]),
        ('KeyAgreement a = KeyAgreement.getInstance("ECDHX");', [("javax.crypto", "javax.crypto.KeyAgreement.getInstance", "?")])],
    forbid=[])

grp("java-skf-spec", "SecretKeyFactory, SecretKeySpec and key spec classes", [
    "import javax.crypto.SecretKeyFactory;", "import javax.crypto.spec.SecretKeySpec;",
    "import javax.crypto.spec.GCMParameterSpec;", "import javax.crypto.spec.DESKeySpec;", "import javax.crypto.spec.DESedeKeySpec;",
    "import javax.crypto.spec.OAEPParameterSpec;", "import java.security.spec.ECGenParameterSpec;",
    "import java.security.spec.RSAKeyGenParameterSpec;", "import java.security.spec.PSSParameterSpec;"], [
    JB("javax.crypto", "javax.crypto.SecretKeyFactory.getInstance", "kdf", ef=(0, "name"),
       code='SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");', exp="PBKDF2-HMAC-SHA-256", src="std",
       more=[('SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");', "PBKDF2-HMAC-SHA-1"),
             ('SecretKeyFactory f = SecretKeyFactory.getInstance("DESede");', "3DES")],
       notes="PBKDF2With<prf> names are registered on new child entities of PBKDF2 (library-bindings-extra.json)."),
    JB("javax.crypto.spec", "javax.crypto.spec.SecretKeySpec", "encrypt", ef=(1, "name"),
       code='Object k = new SecretKeySpec(b, "AES");', exp="AES", src="sks",
       more=[('Object k = new SecretKeySpec(b, "DES");', "DES"), ('Object k = new SecretKeySpec(b, "HmacSHA256");', "HMAC-SHA-256")],
       notes="Role is a default: the algorithm name may be a cipher or a MAC."),
    JB("javax.crypto.spec", "javax.crypto.spec.GCMParameterSpec", "encrypt", "GCM", params=[(0, "tag-bits")],
       code="Object s = new GCMParameterSpec(128, iv);", src="gcm"),
    JB("javax.crypto.spec", "javax.crypto.spec.DESKeySpec", "encrypt", "DES", code="Object s = new DESKeySpec(b);", src="specs"),
    JB("javax.crypto.spec", "javax.crypto.spec.DESedeKeySpec", "encrypt", "3DES", code="Object s = new DESedeKeySpec(b);", src="specs"),
    JB("javax.crypto.spec", "javax.crypto.spec.OAEPParameterSpec", "hash", ef=(0, "name"),
       code='Object s = new OAEPParameterSpec("SHA-256", "MGF1", p, src);', exp="SHA-256", src="specs",
       notes="Argument 0 names the OAEP digest, not the RSA key."),
    JB("java.security.spec", "java.security.spec.PSSParameterSpec", "hash", ef=(0, "name"),
       code='Object s = new PSSParameterSpec("SHA-256", "MGF1", p, 32, 1);', exp="SHA-256", src="specs",
       notes="Argument 0 names the PSS digest."),
    JB("java.security.spec", "java.security.spec.ECGenParameterSpec", "key-agree", ef=(0, "curve"),
       code='Object s = new ECGenParameterSpec("secp256r1");', exp="P-256", src="specs",
       more=[('Object s = new ECGenParameterSpec("secp384r1");', "P-384"), ('Object s = new ECGenParameterSpec("secp256k1");', "secp256k1")]),
    JB("java.security.spec", "java.security.spec.RSAKeyGenParameterSpec", "encrypt", "RSA", params=[(0, "key-bits")],
       code="Object s = new RSAKeyGenParameterSpec(2048, e);", src="specs"),
], neg=[('Object k = new SecretKeySpec(b, "AES-CBC-X");', [("javax.crypto.spec", "javax.crypto.spec.SecretKeySpec", "?")]),
        ('Object k = new SecretKeySpec(b, alg);', [("javax.crypto.spec", "javax.crypto.spec.SecretKeySpec", "?")]),
        ('Object s = new ECGenParameterSpec(name);', [("java.security.spec", "java.security.spec.ECGenParameterSpec", "?")]),
        ('Object s = new IvParameterSpec(iv);', [])],
    forbid=[])

# ----------------------------------------------------------------- rng
grp("java-random", "SecureRandom, java.util.Random, Math.random", [
    "import java.security.SecureRandom;", "import java.util.Random;"], [
    JB("java.security", "java.security.SecureRandom", "rng", "Java-SecureRandom", code="SecureRandom r = new SecureRandom();", src="sr"),
    JB("java.security", "java.security.SecureRandom.getInstance", "rng", "Java-SecureRandom",
       code='SecureRandom r = SecureRandom.getInstance("SHA1PRNG");', src="sr",
       notes="Algorithm argument (SHA1PRNG, DRBG, NativePRNG...) is not read: the class entity is bound."),
    JB("java.security", "java.security.SecureRandom.getInstanceStrong", "rng", "Java-SecureRandom",
       code="SecureRandom r = SecureRandom.getInstanceStrong();", src="sr"),
    JB("java.util", "java.util.Random", "rng", "LCG", code="Random r = new Random();", src="rand",
       notes="Docs: 48-bit seed, linear congruential formula, not cryptographically secure."),
    JB("java.lang", "Math.random", "rng", "LCG", code="double d = Math.random();", src="math",
       notes="java.lang names stay unqualified in the Java reader. Docs: uses a single new java.util.Random."),
    JB("java.lang", "java.lang.Math.random", "rng", "LCG", code="double d = java.lang.Math.random();", src="math"),
], neg=[("Object r = ThreadLocalRandom.current();", []), ("long t = System.nanoTime();", []),
        ("Object r = new lookalike.Random();", []), ("double d = Mathx.random();", []),
        ("Object r = new SecureRandomX();", [])],
    forbid=[])

grp("java-ssl", "SSLContext.getInstance protocol", ["import javax.net.ssl.SSLContext;"], [
    JB("javax.net.ssl", "javax.net.ssl.SSLContext.getInstance", "encrypt", ef=(0, "protocol"),
       code='SSLContext c = SSLContext.getInstance("TLSv1");', exp="TLS-1.0", src="ssl",
       more=[('SSLContext c = SSLContext.getInstance("TLSv1.2");', "TLS-1.2"), ('SSLContext c = SSLContext.getInstance("TLSv1.3");', "TLS-1.3"),
             ('SSLContext c = SSLContext.getInstance("SSLv3");', "SSL-3.0"), ('SSLContext c = SSLContext.getInstance("TLS");', "?")],
       notes="The generic name TLS selects no fixed version and stays unresolved.")],
    neg=[('SSLContext c = SSLContext.getDefault();', []), ('SSLContext c = SSLContext.getInstance(proto);', [("javax.net.ssl", "javax.net.ssl.SSLContext.getInstance", "?")]),
         ('SSLContext c = SSLContext.getInstance("TLSv9");', [("javax.net.ssl", "javax.net.ssl.SSLContext.getInstance", "?")])],
    forbid=[])

# ----------------------------------------------------------- Bouncy Castle
BC = "org.bouncycastle"


def bc(pkg, cls, role, ent, src, notes=""):
    sym = f"{BC}.{pkg}.{cls}"
    return JB(BC, sym, role, ent, code=f"Object o = new {cls}();", src=src, notes=notes)


def bcgrp(gid, title, pkg, items, neg, forbid=()):
    imps = [f"import {BC}.{pkg}.{c};" for c, *_ in items] + [f"import {BC}.{pkg}.{c};" for c in neg_imp.get(gid, [])]
    return imps


neg_imp = {}
dig = [("MD2Digest", "MD2"), ("MD4Digest", "MD4"), ("MD5Digest", "MD5"), ("SHA1Digest", "SHA-1"), ("SHA224Digest", "SHA-224"),
       ("SHA256Digest", "SHA-256"), ("SHA384Digest", "SHA-384"), ("SHA512Digest", "SHA-512"),
       ("SHA3Digest", "SHA-3"), ("RIPEMD160Digest", "RIPEMD-160"), ("Blake2bDigest", "BLAKE2b"), ("Blake2sDigest", "BLAKE2s"),
       ("Blake3Digest", "BLAKE3"), ("SM3Digest", "SM3")]
grp("java-bc-digests", "BouncyCastle lightweight digests", [f"import {BC}.crypto.digests.{c};" for c, _ in dig] + [
    f"import {BC}.crypto.digests.SHA512tDigest;", f"import {BC}.crypto.digests.GOST3411Digest;"],
    [bc("crypto.digests", c, "hash", e, "bc-dig", "Variable output size (constructor argument) is not read." if c == "SHA3Digest" else "") for c, e in dig],
    neg=[("Object o = new SHA512tDigest(256);", []), ("Object o = new GOST3411Digest();", []),
         ("Object o = new SHA256DigestX();", []), ("Object o = new SHA2Digest();", [])],
    forbid=["SHA-256", "SHA-512"])

eng = [("AESEngine", "AES"), ("AESLightEngine", "AES"), ("DESEngine", "DES"), ("DESedeEngine", "3DES"), ("RC2Engine", "RC2"),
       ("RC4Engine", "RC4"), ("BlowfishEngine", "Blowfish"), ("CamelliaEngine", "Camellia"), ("ARIAEngine", "ARIA"),
       ("SM4Engine", "SM4"), ("ChaChaEngine", "ChaCha20"), ("ChaCha7539Engine", "ChaCha20"), ("RSAEngine", "RSA"),
       ("ElGamalEngine", "ElGamal")]
grp("java-bc-engines", "BouncyCastle lightweight cipher engines", [f"import {BC}.crypto.engines.{c};" for c, _ in eng] + [
    f"import {BC}.crypto.engines.TwofishEngine;", f"import {BC}.crypto.engines.SerpentEngine;"],
    [bc("crypto.engines", c, "encrypt", e, "bc-eng") for c, e in eng],
    neg=[("Object o = new TwofishEngine();", []), ("Object o = new SerpentEngine();", []), ("Object o = new AESEngineX();", [])],
    forbid=["AES", "DES"])

mod = [("CBCBlockCipher", "CBC"), ("GCMBlockCipher", "GCM"), ("CCMBlockCipher", "CCM"), ("CFBBlockCipher", "CFB"),
       ("OFBBlockCipher", "OFB"), ("SICBlockCipher", "CTR"), ("OCBBlockCipher", "OCB"), ("GCMSIVBlockCipher", "GCM-SIV"),
       ("ChaCha20Poly1305", "ChaCha20-Poly1305"), ("XChaCha20Poly1305", "XChaCha20-Poly1305")]
grp("java-bc-modes", "BouncyCastle block-cipher modes", [f"import {BC}.crypto.modes.{c};" for c, _ in mod] + [
    f"import {BC}.crypto.modes.EAXBlockCipher;", f"import {BC}.crypto.modes.PaddedBlockCipher;"],
    [bc("crypto.modes", c, "encrypt", e, "bc-mod", "SIC is the segmented integer counter mode, i.e. CTR." if c == "SICBlockCipher" else "") for c, e in mod],
    neg=[("Object o = new EAXBlockCipher(e);", []), ("Object o = new PaddedBlockCipher(c);", []), ("Object o = new CBCBlockCipherX();", [])],
    forbid=["CBC", "GCM"])

mac = [("HMac", "HMAC"), ("CMac", "CMAC"), ("GMac", "GMAC"), ("Poly1305", "Poly1305")]
grp("java-bc-macs", "BouncyCastle MACs", [f"import {BC}.crypto.macs.{c};" for c, _ in mac] + [f"import {BC}.crypto.macs.SipHash;"],
    [bc("crypto.macs", c, "mac", e, "bc-mac") for c, e in mac],
    neg=[("Object o = new SipHash();", []), ("Object o = new HMacX(d);", [])], forbid=["HMAC"])

gen = [("RSAKeyPairGenerator", "RSA", "encrypt"), ("ECKeyPairGenerator", "ECC", "sign"), ("Ed25519KeyPairGenerator", "Ed25519", "sign"),
       ("Ed448KeyPairGenerator", "Ed448", "sign"), ("X25519KeyPairGenerator", "X25519", "key-agree"),
       ("X448KeyPairGenerator", "X448", "key-agree"), ("DHKeyPairGenerator", "DH", "key-agree"), ("DSAKeyPairGenerator", "DSA", "sign"),
       ("ElGamalKeyPairGenerator", "ElGamal", "encrypt"), ("PKCS5S2ParametersGenerator", "PBKDF2", "kdf"),
       ("PKCS5S1ParametersGenerator", "PBKDF1", "kdf"), ("HKDFBytesGenerator", "HKDF", "kdf"), ("Argon2BytesGenerator", "Argon2", "kdf"),
       ("MLKEMKeyPairGenerator", "ML-KEM", "key-agree"), ("MLDSAKeyPairGenerator", "ML-DSA", "sign")]
gb = [bc("crypto.generators", c, r, e, "bc-gen", "Role is a default; curve or size comes from the parameters object." if r != "kdf" else "") for c, e, r in gen]
gb.append(JB(BC, f"{BC}.crypto.generators.SCrypt.generate", "kdf", "scrypt", params=[(2, "cost"), (4, "parallelism"), (5, "output-bytes")],
             code="byte[] k = SCrypt.generate(pw, salt, 16384, 8, 1, 32);", src="bc-gen"))
gb.append(JB(BC, f"{BC}.crypto.generators.BCrypt.generate", "kdf", "bcrypt", params=[(2, "cost")],
             code="byte[] k = BCrypt.generate(pw, salt, 12);", src="bc-gen"))
grp("java-bc-generators", "BouncyCastle key and KDF generators", [f"import {BC}.crypto.generators.{c};" for c, _, _ in gen] + [
    f"import {BC}.crypto.generators.SCrypt;", f"import {BC}.crypto.generators.BCrypt;", f"import {BC}.crypto.generators.KDF2BytesGenerator;"],
    gb, neg=[("Object o = new KDF2BytesGenerator(d);", []), ("Object o = new RSAKeyPairGeneratorX();", []),
             ("byte[] k = SCrypt.generate2(pw, salt, 1, 1, 1, 32);", [])],
    forbid=["RSA", "scrypt"])

sg = [("RSADigestSigner", "RSASSA-PKCS1-v1_5"), ("PSSSigner", "RSASSA-PSS"), ("ECDSASigner", "ECDSA"), ("DSASigner", "DSA"),
      ("Ed25519Signer", "Ed25519"), ("Ed448Signer", "Ed448"), ("MLDSASigner", "ML-DSA"), ("SLHDSASigner", "SLH-DSA")]
enc = [("PKCS1Encoding", "RSAES-PKCS1-v1_5"), ("OAEPEncoding", "RSAES-OAEP")]
sgb = [bc("crypto.signers", c, "sign", e, "bc-sig") for c, e in sg] + [bc("crypto.encodings", c, "encrypt", e, "bc-enc") for c, e in enc]
sgb.append(JB(BC, f"{BC}.jce.provider.BouncyCastleProvider", "encrypt", "BouncyCastle", code="Object p = new BouncyCastleProvider();", src="bc-enc",
              notes="Registers the provider; the library entity is bound, no algorithm is implied. Role is a default."))
grp("java-bc-signers-provider", "BouncyCastle signers, RSA encodings and the provider", [f"import {BC}.crypto.signers.{c};" for c, _ in sg] + [
    f"import {BC}.crypto.encodings.{c};" for c, _ in enc] + [f"import {BC}.jce.provider.BouncyCastleProvider;",
                                                                 f"import {BC}.crypto.signers.GenericSigner;", f"import {BC}.crypto.signers.X931Signer;"],
    sgb, neg=[("Object o = new GenericSigner(e, d);", []), ("Object o = new X931Signer(e, d);", []),
              ("Object o = new BouncyCastleProviderX();", []), ("Object o = new PSSSignerX();", [])],
    forbid=["RSASSA-PSS", "BouncyCastle"])
