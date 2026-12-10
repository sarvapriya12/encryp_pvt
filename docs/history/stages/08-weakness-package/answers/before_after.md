# Stage 08: corpus scores before and after

Corpus: `D:\Encryp\test_repos` (Go, Python, Java are the languages with labelled source cases).
Scorer: `encryp-inv score --truth test_repos --findings <file> [--lenient]`, findings from
`encryp-inv scan test_repos --format json --rel-to test_repos`.
"Before" is the same binary with `--no-resolve --no-libraries` (the single-file engine of Stage 07; the
findings file saved before the stage started agreed with it). "After" is the default run.

| Mode    | Group          | TP before | TP after | FP before | FP after | FN before | FN after | F1 before | F1 after |
|---------|----------------|-----------|----------|-----------|----------|-----------|----------|-----------|----------|
| strict  | go             | 17 | 17 | 1 | 1 | 1 | 1 | 0.944 | 0.944 |
| strict  | java           | 18 | 18 | 1 | 1 | 0 | 0 | 0.973 | 0.973 |
| strict  | python         | 24 | 25 | 2 | 1 | 5 | 4 | 0.873 | 0.909 |
| strict  | go+java+python | 59 | 60 | 4 | 3 | 6 | 5 | 0.922 | 0.938 |
| lenient | go             | 18 | 18 | 0 | 0 | 0 | 0 | 1.000 | 1.000 |
| lenient | java           | 18 | 18 | 1 | 1 | 0 | 0 | 0.973 | 0.973 |
| lenient | python         | 24 | 25 | 2 | 1 | 5 | 4 | 0.873 | 0.909 |
| lenient | go+java+python | 60 | 61 | 3 | 2 | 5 | 4 | 0.938 | 0.953 |

Strict headline, whole corpus (all labelled directories): TP 60, FP 3, FN 118, precision 0.952, recall 0.337.

What changed:

- py-wrapper-md5: now a TP (the call site of the wrapper reports MD5, medium confidence, with the route in the detail).
- py-env-algo: stays unknown (the argument is an environment read with no default and no config value); the expression is shown.
- One false positive removed: the wrapper definition used to report an unknown/guessed finding at the definition; it is now replaced by the call sites' findings.
- No new false positive, no TP lost.

Remaining misses in the three languages (strict): go-aes-ecb-by-hand, py-handwritten-chacha, py-xor-obfuscation
(handwritten, documented misses), py-ec-p256 (ambiguous, scored as such), py-jwt-none (a wrong answer, not caused by
this stage). The 118 FN of the whole corpus are mostly the languages and formats other stages own (C, C++, C#, JS, TS,
Rust, manifests, PEM, config).
