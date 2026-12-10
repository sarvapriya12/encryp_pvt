# Binding coverage (stage 06, step 1)

Authored from API documentation; every source below was accessed 2026-12-09. A source marked `verify` was not read in primary form for this entry (page not fetched, or only the list of names read) and is flagged `verify` in the data.

Conventions: `library` is the Go import path, the Python distribution or stdlib module, or the Java package. `symbol` is exactly what the stage 05 reader emits (Go `<import path>.<Name>`, Python resolved dotted path, Java qualified class + method). `Library` entities are matched by whole name only. Evidence is not a binding field: a call observation is `called`, an import observation is `mentioned` (the Go import bindings exist for that).

## go

216 bindings.

| Library | Bindings | Symbols (short) | Sources (accessed 2026-12-09) |
|---|---|---|---|
| crypto/md5 | 3 | New, Sum, md5 | https://pkg.go.dev/crypto/md5 |
| crypto/sha1 | 3 | New, Sum, sha1 | https://pkg.go.dev/crypto/sha1 |
| crypto/sha256 | 5 | New, New224, Sum224, Sum256, sha256 | https://pkg.go.dev/crypto/sha256 |
| crypto/sha512 | 9 | New, New384, New512_224, New512_256, Sum384, Sum512, Sum512_224, Sum512_256, sha512 | https://pkg.go.dev/crypto/sha512 |
| crypto/sha3 | 15 | New224, New256, New384, New512, NewCSHAKE128, NewCSHAKE256, NewSHAKE128, NewSHAKE256, Sum224, Sum256, Sum384, Sum512, SumSHAKE128, SumSHAKE256, sha3 | https://pkg.go.dev/crypto/sha3 |
| golang.org/x/crypto/sha3 | 17 | New224, New256, New384, New512, NewCShake128, NewCShake256, NewLegacyKeccak256, NewLegacyKeccak512, NewShake128, NewShake256, ShakeSum128, ShakeSum256, Sum22... | https://pkg.go.dev/golang.org/x/crypto/sha3 |
| golang.org/x/crypto/md4 | 2 | New, md4 | https://pkg.go.dev/golang.org/x/crypto/md4 |
| golang.org/x/crypto/ripemd160 | 2 | New, ripemd160 | https://pkg.go.dev/golang.org/x/crypto/ripemd160 |
| golang.org/x/crypto/blake2b | 8 | New, New256, New384, New512, Sum256, Sum384, Sum512, blake2b | https://pkg.go.dev/golang.org/x/crypto/blake2b |
| golang.org/x/crypto/blake2s | 3 | New256, Sum256, blake2s | https://pkg.go.dev/golang.org/x/crypto/blake2s (verify) |
| crypto/aes | 2 | NewCipher, aes | https://pkg.go.dev/crypto/aes |
| crypto/des | 3 | NewCipher, NewTripleDESCipher, des | https://pkg.go.dev/crypto/des |
| crypto/rc4 | 2 | NewCipher, rc4 | https://pkg.go.dev/crypto/rc4 |
| golang.org/x/crypto/blowfish | 3 | NewCipher, NewSaltedCipher, blowfish | https://pkg.go.dev/golang.org/x/crypto/blowfish |
| crypto/cipher | 10 | NewCBCDecrypter, NewCBCEncrypter, NewCFBDecrypter, NewCFBEncrypter, NewCTR, NewGCM, NewGCMWithNonceSize, NewGCMWithRandomNonce, NewGCMWithTagSize, NewOFB | https://pkg.go.dev/crypto/cipher |
| golang.org/x/crypto/chacha20poly1305 | 3 | New, NewX, chacha20poly1305 | https://pkg.go.dev/golang.org/x/crypto/chacha20poly1305 |
| golang.org/x/crypto/chacha20 | 2 | NewUnauthenticatedCipher, chacha20 | https://pkg.go.dev/golang.org/x/crypto/chacha20 |
| crypto/rsa | 13 | DecryptOAEP, DecryptPKCS1v15, DecryptPKCS1v15SessionKey, EncryptOAEP, EncryptOAEPWithOptions, EncryptPKCS1v15, GenerateKey, GenerateMultiPrimeKey, SignPKCS1v... | https://pkg.go.dev/crypto/rsa |
| crypto/ecdsa | 6 | GenerateKey, Sign, SignASN1, Verify, VerifyASN1, ecdsa | https://pkg.go.dev/crypto/ecdsa |
| crypto/ed25519 | 6 | GenerateKey, NewKeyFromSeed, Sign, Verify, VerifyWithOptions, ed25519 | https://pkg.go.dev/crypto/ed25519 |
| crypto/dsa | 5 | GenerateKey, GenerateParameters, Sign, Verify, dsa | https://pkg.go.dev/crypto/dsa |
| crypto/elliptic | 4 | P224, P256, P384, P521 | https://pkg.go.dev/crypto/elliptic |
| crypto/ecdh | 5 | P256, P384, P521, X25519, ecdh | https://pkg.go.dev/crypto/ecdh |
| golang.org/x/crypto/curve25519 | 4 | ScalarBaseMult, ScalarMult, X25519, curve25519 | https://pkg.go.dev/golang.org/x/crypto/curve25519 |
| crypto/mlkem | 7 | GenerateKey1024, GenerateKey768, NewDecapsulationKey1024, NewDecapsulationKey768, NewEncapsulationKey1024, NewEncapsulationKey768, mlkem | https://pkg.go.dev/crypto/mlkem |
| crypto/hmac | 2 | New, hmac | https://pkg.go.dev/crypto/hmac |
| crypto/pbkdf2 | 2 | Key, pbkdf2 | https://pkg.go.dev/crypto/pbkdf2 |
| crypto/hkdf | 4 | Expand, Extract, Key, hkdf | https://pkg.go.dev/crypto/hkdf |
| golang.org/x/crypto/pbkdf2 | 2 | Key, pbkdf2 | https://pkg.go.dev/golang.org/x/crypto/pbkdf2 |
| golang.org/x/crypto/hkdf | 4 | Expand, Extract, New, hkdf | https://pkg.go.dev/golang.org/x/crypto/hkdf |
| golang.org/x/crypto/scrypt | 2 | Key, scrypt | https://pkg.go.dev/golang.org/x/crypto/scrypt |
| golang.org/x/crypto/argon2 | 3 | IDKey, Key, argon2 | https://pkg.go.dev/golang.org/x/crypto/argon2 |
| golang.org/x/crypto/bcrypt | 3 | CompareHashAndPassword, GenerateFromPassword, bcrypt | https://pkg.go.dev/golang.org/x/crypto/bcrypt |
| crypto/rand | 5 | Int, Prime, Read, Text, rand | https://pkg.go.dev/crypto/rand |
| math/rand | 19 | ExpFloat64, Float32, Float64, Int, Int31, Int31n, Int63, Int63n, Intn, New, NewSource, NormFloat64, Perm, Read, Seed, Shuffle, Uint32, Uint64, rand | https://pkg.go.dev/math/rand |
| math/rand/v2 | 20 | ExpFloat64, Float32, Float64, Int, Int32, Int32N, Int64, Int64N, IntN, N, NormFloat64, Perm, Shuffle, Uint, Uint32, Uint32N, Uint64, Uint64N, UintN, v2 | https://pkg.go.dev/math/rand/v2 |
| crypto/tls | 2 | MaxVersion, MinVersion | https://pkg.go.dev/crypto/tls |
| crypto/x509 | 6 | MarshalECPrivateKey, MarshalPKCS1PrivateKey, MarshalPKCS1PublicKey, ParseECPrivateKey, ParsePKCS1PrivateKey, ParsePKCS1PublicKey | https://pkg.go.dev/crypto/x509 (verify) |

## python

293 bindings.

| Library | Bindings | Symbols (short) | Sources (accessed 2026-12-09) |
|---|---|---|---|
| hashlib | 18 | blake2b, blake2s, file_digest, md5, new, pbkdf2_hmac, scrypt, sha1, sha224, sha256, sha384, sha3_224, sha3_256, sha3_384, sha3_512, sha512, shake_128, shake_256 | https://docs.python.org/3/library/hashlib.html |
| hmac | 3 | HMAC, digest, new | https://docs.python.org/3/library/hmac.html |
| secrets | 7 | SystemRandom, choice, randbelow, randbits, token_bytes, token_hex, token_urlsafe | https://docs.python.org/3/library/secrets.html |
| random | 14 | Random, SystemRandom, choice, choices, gauss, getrandbits, randbytes, randint, random, randrange, sample, seed, shuffle, uniform | https://docs.python.org/3/library/random.html (verify) |
| os | 2 | getrandom, urandom | https://docs.python.org/3/library/os.html (verify) |
| ssl | 1 | SSLContext | https://docs.python.org/3/library/ssl.html |
| cryptography | 86 | AES, AES128, AES256, AESCCM, AESGCM, AESGCMSIV, AESOCB3, ARC4, Argon2d, Argon2i, Argon2id, BLAKE2b, BLAKE2s, Blowfish, BrainpoolP256R1, BrainpoolP384R1, Brai... | https://cryptography.io/en/latest/hazmat/primitives/cryptographic-hashes/<br>https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/<br>https://cryptography.io/en/latest/hazmat/decrepit/ciphers/<br>https://cryptography.io/en/latest/hazmat/primitives/aead/<br>https://cryptography.io/en/latest/fernet/<br>https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/<br>https://cryptography.io/en/latest/hazmat/primitives/asymmetric/dsa/ (verify)<br>https://cryptography.io/en/latest/hazmat/primitives/asymmetric/dh/<br>https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ec/<br>https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/ (verify)<br>https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/<br>https://cryptography.io/en/latest/hazmat/primitives/mac/hmac/<br>https://cryptography.io/en/latest/hazmat/primitives/mac/cmac/ (verify) |
| pycryptodome | 55 | HKDF, PBKDF1, PBKDF2, SP800_108_Counter, bcrypt, choice, construct, generate, get_random_bytes, getrandbits, import_key, new, randint, randrange, sample, scr... | https://www.pycryptodome.org/src/cipher/cipher<br>https://www.pycryptodome.org/src/hash/hash<br>https://www.pycryptodome.org/src/public_key/rsa<br>https://www.pycryptodome.org/src/protocol/kdf<br>https://www.pycryptodome.org/src/random/random (verify) |
| pycryptodomex | 55 | HKDF, PBKDF1, PBKDF2, SP800_108_Counter, bcrypt, choice, construct, generate, get_random_bytes, getrandbits, import_key, new, randint, randrange, sample, scr... | https://www.pycryptodome.org/src/introduction<br>https://www.pycryptodome.org/src/public_key/rsa |
| pycrypto | 35 | PBKDF1, PBKDF2, choice, construct, generate, get_random_bytes, getrandbits, importKey, new, randint, randrange, sample, shuffle | https://www.dlitz.net/software/pycrypto/api/current/ (verify) |
| bcrypt | 3 | checkpw, gensalt, hashpw | https://pypi.org/project/bcrypt/ |
| passlib | 12 | hash, verify | https://passlib.readthedocs.io/en/stable/lib/passlib.hash.html (verify) |
| pyjwt | 1 | encode | https://pyjwt.readthedocs.io/en/stable/api.html |
| python-jose | 1 | encode | https://python-jose.readthedocs.io/en/latest/jwt/index.html (verify) |

## java

94 bindings.

| Library | Bindings | Symbols (short) | Sources (accessed 2026-12-09) |
|---|---|---|---|
| java.security | 7 | SecureRandom, getInstance, getInstanceStrong | https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/MessageDigest.html (verify)<br>https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/Signature.html (verify)<br>https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/KeyPairGenerator.html (verify)<br>https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/KeyFactory.html (verify)<br>https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/SecureRandom.html (verify) |
| javax.crypto | 5 | getInstance | https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/Cipher.html<br>https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/Mac.html (verify)<br>https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/KeyGenerator.html (verify)<br>https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/KeyAgreement.html (verify)<br>https://docs.oracle.com/en/java/javase/21/docs/specs/security/standard-names.html |
| javax.crypto.spec | 5 | DESKeySpec, DESedeKeySpec, GCMParameterSpec, OAEPParameterSpec, SecretKeySpec | https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/spec/SecretKeySpec.html (verify)<br>https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/spec/GCMParameterSpec.html (verify)<br>https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/spec/package-summary.html (verify) |
| java.security.spec | 3 | ECGenParameterSpec, PSSParameterSpec, RSAKeyGenParameterSpec | https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/spec/package-summary.html (verify) |
| java.util | 1 | Random | https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/Random.html |
| java.lang | 2 | random | https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/Math.html |
| javax.net.ssl | 1 | getInstance | https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/net/ssl/SSLContext.html (verify) |
| org.bouncycastle | 70 | AESEngine, AESLightEngine, ARIAEngine, Argon2BytesGenerator, Blake2bDigest, Blake2sDigest, Blake3Digest, BlowfishEngine, BouncyCastleProvider, CBCBlockCipher... | https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/digests<br>https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/engines<br>https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/modes<br>https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/macs<br>https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/generators<br>https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto/signers<br>https://www.bouncycastle.org/documentation/documentation-java/ (verify) |

