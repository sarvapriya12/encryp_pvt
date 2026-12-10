# Stage 10: corpus score before and after the signals pass

Commands (binary built from this tree; "before" is the binary built before this stage's changes, identical in output to `scan --no-signals` on the same tree):

```
encryp-inv scan D:\Encryp\test_repos --format json --rel-to D:\Encryp\test_repos [--no-signals] > findings.json
encryp-inv score --truth D:\Encryp\test_repos --findings findings.json [--lenient]
```

`scan --no-signals` output is byte-identical to the output of the pre-stage binary (`cmp` equal, recorded in verification.md). The corpus was not edited. Numbers are on a 208-case, hand-labelled corpus: they show plumbing works, they are not an accuracy claim. Nine of the twelve corpus directories (c, cpp, csharp, javascript, typescript, rust, config, manifests, pem) have no reader in this tree, so their cases are misses by construction.

## Whole corpus, strict (line tolerance 0, the headline)

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| before | 56 | 4 | 122 | 0.933 | 0.315 | 0.471 |
| after | 59 | 4 | 119 | 0.937 | 0.331 | 0.490 |

## Whole corpus, lenient (3 lines)

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| before | 57 | 3 | 121 | 0.950 | 0.320 | 0.479 |
| after | 60 | 3 | 118 | 0.952 | 0.337 | 0.498 |

## Go + Python + Java rows only (the three directories with a reader), TP / FP / FN

| Mode | before | after | P before -> after | R before -> after | F1 before -> after |
|---|---|---|---|---|---|
| strict | 56 / 4 / 9 | 59 / 4 / 6 | 0.933 -> 0.937 | 0.862 -> 0.908 | 0.896 -> 0.922 |
| lenient | 57 / 3 / 8 | 60 / 3 / 5 | 0.950 -> 0.952 | 0.877 -> 0.923 | 0.912 -> 0.937 |

## Per language, TP / FP / FN

| Language | strict before | strict after | lenient before | lenient after |
|---|---|---|---|---|
| go | 16 / 1 / 2 | 17 / 1 / 1 | 17 / 0 / 1 | 18 / 0 / 0 |
| java | 17 / 1 / 1 | 18 / 1 / 0 | 17 / 1 / 1 | 18 / 1 / 0 |
| python | 23 / 2 / 6 | 24 / 2 / 5 | 23 / 2 / 6 | 24 / 2 / 5 |

## Categories the stage touches, TP / FP / FN (whole corpus; strict = lenient here)

| Category | before | after | Note |
|---|---|---|---|
| signal | 1 / 0 / 9 | 3 / 0 / 7 | found: go-tls-insecure (was paired with the TLS finding before; now has its own), java-allow-all-hostnames, py-http-no-verify. Open: c, cpp, csharp, javascript, rust signal labels and the config labels (no reader here) |
| tls | 2 / 0 / 7 | 3 / 0 / 6 | go-tls10-min is freed by the signal on its line (the pairing problem). Open: c-sslv23 and the four config TLS labels (no reader / no config bindings) |
| jwt | 1 / 1 / 4 | 1 / 1 / 4 | unchanged: py-jwt-none is reported by the binding as `JWS-none` while the label says `none` (stage 06 open question); the JWT signal defers to that finding, so it adds nothing there. ts-jwt-none and cfg-spring-jwt-none need the JS/TS and config readers |

The two flag-field counts the scorer reports (field accuracy, "among matched findings") moved from flags 22/56 to 25/59: the three new matched findings agree on flags, evidence and primitive. The `tls` labels that expect `[deprecated, insecure-config]` still get `[deprecated]` from the bindings' algorithm finding (see open-questions.md).

## What the signals add on the three readable directories

Exactly three signal findings, no other finding changed:

| Location | Rule | Confidence |
|---|---|---|
| go/app/crypto.go:65:21 | signal-tls-verification-disabled (go-field) | high |
| java/src/main/java/fx/Signals.java:15:39 | signal-tls-verification-disabled (java-lambda-verifier) | medium |
| python/app/signals.py:8:12 | signal-tls-verification-disabled (python-verify-false) | high |

Silent by design on the corpus: the deprecated-version, JWT-none and weak-RNG signals defer to the algorithm findings on their lines; `http://example.invalid/data` (python line 8) is excluded in code; the https/loopback/comment cases produce nothing.
