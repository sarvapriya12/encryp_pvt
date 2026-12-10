# Stage 09 benchmark per language (2026-12-09)

Strict scoring is the headline. The corpus has 208 labels (178 TP, 29 TN, 1 UNK) and is a small development set; no held-out split is implemented. All nine new directories scanned without error.

| Directory | TP | FP | FN | Precision | Recall | F1 | TN-line FP |
|---|---:|---:|---:|---:|---:|---:|---:|
| c | 12 | 0 | 4 | 1.000 | 0.750 | 0.857 | 0 |
| cpp | 5 | 0 | 2 | 1.000 | 0.714 | 0.833 | 0 |
| javascript | 13 | 1 | 3 | 0.929 | 0.812 | 0.867 | 0 |
| typescript | 4 | 2 | 3 | 0.667 | 0.571 | 0.615 | 0 |
| rust | 10 | 0 | 3 | 1.000 | 0.769 | 0.870 | 0 |
| csharp | 12 | 1 | 4 | 0.923 | 0.750 | 0.828 | 0 |
| config | 11 | 8 | 5 | 0.579 | 0.688 | 0.629 | 0 |
| manifests | 15 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| pem | 7 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |

Strict overall: TP 149, FP 15, FN 29, P 0.908537, R 0.837079, F1 0.871345.
Lenient (line tolerance 3, diagnostic only): TP 151, FP 13, FN 27, F1 0.883041.
Primary composite (strict): TP 148, FP 10, FN 30, F1 0.880952.

TN cases hit: 0 of 29. Every source binding in this stage has a source marked `verify: true`; no primary API document was read in this session.

## Misses and false positives in the nine directories

### c

Misses (4): c-handwritten-chacha (missed), c-rsa-pkcs1 (missed), c-weak-rand (missed), c-sslv23 (missed).

False positives (0): none.

### cpp

Misses (2): cpp-mt19937 (missed), cpp-random-device (missed).

False positives (0): none.

### javascript

Misses (3): js-rsa-1024 (ambiguous), js-rsa-2048 (ambiguous), js-ec-p256 (ambiguous).

False positives (1): javascript/src/crypto_use.js:40 signal-tls-verification-disabled (duplicate).

### typescript

Misses (3): ts-jwt-none (wrong), ts-jwt-rs256 (missed), ts-ml-kem (missed).

False positives (2): typescript/src/crypto_use.ts:20 signal-jwt-alg-none (wrong-answer), typescript/src/crypto_use.ts:20 signal-jwt-alg-none (wrong-answer).

### rust

Misses (3): rs-ring-gcm (missed), rs-rsa-pkcs1 (missed), rs-ml-kem (missed).

False positives (0): none.

### csharp

Misses (4): cs-aes-ecb (missed), cs-rsa-pkcs1 (missed), cs-rsa-oaep (missed), cs-weak-rng (missed).

False positives (1): csharp/src/CryptoUse.cs:9 csharp-aes-create (unlabelled).

### config

Misses (5): cfg-yaml-tls-min (abstained), cfg-nginx-tls10 (wrong), cfg-spring-jwt-none (wrong), cfg-ssh-ciphers (abstained), cfg-ssh-kex (wrong).

False positives (8): config/nginx/site.conf:4 config-ssl-protocols (wrong-answer), config/nginx/site.conf:5 config-ssl-ciphers (duplicate), config/nginx/site.conf:5 config-ssl-ciphers (duplicate), config/spring/application.properties:3 config-server-ssl-ciphers (duplicate), config/spring/application.properties:3 config-server-ssl-ciphers (duplicate), config/spring/application.properties:4 config-jwt-algorithm (wrong-answer), config/ssh/sshd_config:4 config-kexalgorithms (wrong-answer), config/ssh/sshd_config:5 config-hostkeyalgorithms (duplicate).

### manifests

Misses (0): none.

False positives (0): none.

### pem

Misses (0): none.

False positives (0): none.

## Interpretation

Config lists and TLS cipher suites can yield several true component findings on one labelled line; the scorer pairs only one and counts the rest as duplicates. The nginx TLS label groups TLS 1.0 and 1.1, while the binding reports the first listed protocol. JOSE `none` remains a scoped name (`JWS-none`), so the scorer labels `none` as a different family. The six reader-level identifier-reference gaps from the handoff remain explicit in `creaderKnownGaps`. Other misses reflect binding coverage and unresolved nested/object arguments. No findings hit a TN line.
