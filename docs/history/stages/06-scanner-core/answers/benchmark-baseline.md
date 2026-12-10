# Stage 06 step 5: corpus baseline (go, python, java)

Command, run from `D:\Encryp` with the binary built from this tree:

```
encryp-inv scan test_repos --format json --rel-to test_repos [--composite parts|primary] > findings.json
encryp-inv score --truth <go,python,java ground truth only> --findings findings.json [--lenient]
```

The scorer is unchanged. Strict means line tolerance 0 (the headline); lenient means 3 lines. "Truth" here is the `go`, `python` and `java` directories of the corpus only (65 labelled cases that these three readers can reach: 56 + 9 misses). The other nine corpus directories (c, config, cpp, csharp, javascript, manifests, pem, rust, typescript: 113 resolvable cases) have no reader yet, so they are all misses by construction; the whole-corpus line is at the end. Corpus not edited, fixtures not special-cased.

## Why 0 findings

`scan D:\Encryp\test_repos\python --stats` printed `observations: 96, findings: 0`. The engine indexed bindings under `library + "." + symbol`, but the data holds the fully qualified symbol in `symbol` (for example library `hashlib`, symbol `hashlib.md5`), so every lookup asked for `hashlib.hashlib.md5`. Fix: the index is keyed by `(language, symbol)`. Several libraries may bind the same symbol (identical answers merge, differing answers are ambiguous). Because a bare symbol no longer carries the library, Python and Go matches now need an import that covers the symbol (the readers only qualify a name through an import; an exact import match is required), so a local function called `md5` is not a hit. Java is not gated (fully qualified names come from single-type imports, and the `java.lang` fallback exists). After the fix the same command prints `findings: 27 total; resolved 24, ambiguous 1, unknown 2`.

## Strict baseline, per fix stage

| Stage | go TP/FP/FN | java TP/FP/FN | python TP/FP/FN | go+py+java TP/FP/FN | P | R | F1 |
|---|---|---|---|---|---|---|---|
| 0. as received (0 findings) | 0/0/18 | 0/0/18 | 0/0/29 | 0/0/65 | n/a | 0.000 | 0.000 |
| 1. index key fixed + import gate (first real scan) | 16/3/2 | 16/2/2 | 21/7/8 | 53/12/12 | 0.815 | 0.815 | 0.815 |
| 2. binding data and schema fixes (keyword args, params_only, default_mode, wrong indexes, missing nested-call params), `absorbRestated`, parts mode | 16/1/2 | 17/1/1 | 23/3/6 | 56/5/9 | 0.918 | 0.862 | 0.889 |
| 3. `entity_candidates` for `ec.generate_private_key` (final), composite=parts | 16/1/2 | 17/1/1 | 23/2/6 | 56/4/9 | 0.933 | 0.862 | 0.896 |
| 3b. same, `--composite primary` | 16/1/2 | 17/0/1 | 23/2/6 | 56/3/9 | 0.949 | 0.862 | 0.903 |

Lenient (3 lines): stage 1 55/10/10 (P 0.846 R 0.846 F1 0.846); stage 3 parts 57/3/8 (P 0.950 R 0.877 F1 0.912); stage 3 primary 57/2/8 (P 0.966 R 0.877 F1 0.919). Per language lenient, stage 3 parts: go 17/0/1, java 17/1/1, python 23/2/6.

The corpus is 65 cases for these languages and the labels are small and hand-written, so these numbers say "the plumbing and the first binding data work", not "the scanner is 90 percent accurate". Do not quote them as accuracy.

## Final per-category (strict, go+python+java, composite=parts)

| Category | TP | FP | FN | Note |
|---|---|---|---|---|
| direct | 23 | 0 | 1 | miss: py-ec-p256 (ambiguous, see below) |
| composite | 5 | 1 | 0 | FP is the hash part of SHA256withRSA in parts mode (0 with `--composite primary`) |
| concat | 1 | 0 | 0 | |
| constant-var | 1 | 0 | 0 | constants fold with provenance |
| kdf | 2 | 0 | 0 | |
| near-miss | 4 | 0 | 0 | whole-name rule holds |
| non-security | 1 | 0 | 0 | |
| pq | 4 | 0 | 0 | |
| rng | 6 | 0 | 0 | |
| test-dir | 2 | 0 | 0 | context tag test |
| vendored | 3 | 0 | 0 | context tag vendored |
| tls | 2 | 0 | 1 | miss: go-tls10-min, see below |
| jwt | 1 | 1 | 1 | py-jwt-none, see below |
| signal | 1 | 0 | 2 | stage 10 |
| handwritten | 0 | 0 | 3 | stage 08 |
| wrapper | 0 | 0 | 1 | stage 08 |
| (unlabelled) | 0 | 2 | 0 | see false positives |

By primitive and by language, see `score` output in `verification.md`.

## Remaining misses (9, strict) by cause

| Case | Category | Cause | Owner |
|---|---|---|---|
| go-aes-ecb-by-hand | handwritten | Hand-written ECB loop; no library call to bind. The scanner does report `aes.NewCipher` two lines earlier, which counts in lenient mode only. | stage 08 |
| py-handwritten-chacha, py-xor-obfuscation | handwritten | No library call. | stage 08 |
| py-wrapper-md5 | wrapper | `hashlib.new(name)` inside a wrapper: the name is a parameter. The engine reports `unknown` ("name is not a literal or a resolved constant") at the definition line and nothing at the call site. | stage 08 (interprocedural wrappers) |
| go-tls10-min | tls | The finding exists (`TLS-1.0`, line 65, resolved, evidence called). The scorer pairs greedily and the signal label `go-tls-insecure` sits on the same line, so with no signal finding yet the label order leaves the TLS label unpaired. A stage 10 signal finding on that line should free it. Not weakened in the scorer. | stage 10 / scorer pairing |
| java-allow-all-hostnames, py-http-no-verify | signal | Signals (`verify=False`, `ALLOW_ALL_HOSTNAME_VERIFIER`) are stage 10, deliberately not done. | stage 10 |
| py-jwt-none | jwt | The engine resolves `jwt.encode(..., algorithm="none")` to `JWS-none` (correct, weak). The corpus label's expected algorithm is the string `none`, which is not an entity name or alias; the scorer scores a different family as wrong-answer (one FP plus one miss). I did not add `none` as an alias (a whole-name alias `none` is too generic to be safe) and did not touch the scorer. A label-vs-entity decision, see open-questions. | label owner |
| py-ec-p256 | direct | `ec.generate_private_key(ec.SECP256R1())` does not say ECDSA or ECDH. The corpus expects ECDSA from context. The engine says ambiguous with both candidates and the curve (the honest answer); the scorer counts ambiguous as a miss. Before the fix it reported plain `ECC` which scored as a wrong-answer FP. Resolving it needs use-site correlation (a later `sign`/`exchange`/`ECDSA(...)` on the same key), not done. | engine, later |

## False positives (4, strict)

| Finding | Cause |
|---|---|
| go/app/crypto.go:32 `aes.NewCipher` AES | Correct call, unlabelled in strict: the label for this code is the hand-written ECB loop at line 34. Lenient pairs it (the FP disappears in lenient). |
| java Ciphers.java:55 `Signature.getInstance("SHA256withRSA")`, SHA-256 | The composite decomposition emits RSA (labelled) and SHA-256 (not labelled; duplicate). Gone with `--composite primary`. Which is right is a product choice (the plan says two findings), kept as the default. |
| python indirect.py:7 `hashlib.new` unknown | The honest unknown on a non-literal name; the scorer counts an unlabelled unknown as FP. The labelled wrapper case is at line 11. |
| python signals.py:16 `JWS-none` | The jwt-none label issue above. |

## Whole corpus (all 12 directories, strict, parts)

TP 56, FP 4, FN 122, P 0.933, R 0.315, F1 0.471. Recall is low because nine directories have no reader (c, cpp, csharp, javascript, typescript, rust, config, manifests, pem). That is the plan, not a bug.

## What did not move the number, and why it was still done

Keyword-argument addressing, params-only refinement and default modes fix real library behaviour (they remove duplicates and wrong keys) rather than adding TPs; most are visible in the FP column (12 to 5) and in the corrected key sizes (`rsa.generate_private_key(key_size=1024)`, `KeyPairGenerator.initialize(1024)`, bare `Cipher.getInstance("AES")` is ECB, python pbkdf2 iterations). The corpus is too small to show each separately; each has an engine test and a loader test.
