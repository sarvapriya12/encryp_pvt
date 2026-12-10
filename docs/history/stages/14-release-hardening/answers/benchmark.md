# Final benchmark (2026-12-10)

Corpus: `D:\Encryp\test_repos`, 208 labelled cases (178 positive, 29 negative, 1 unknown) in 12 directories.

| Mode | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| strict (headline) | 151 | 30 | 27 | 0.834 | 0.848 | 0.841 |
| lenient (±3 lines) | 153 | 28 | 25 | 0.845 | 0.860 | 0.852 |
| strict, `--composite primary` | 150 | 21 | 28 | 0.877 | 0.843 | 0.860 |

No findings on any of the 29 negative cases; the one unknown case was correctly left unknown.

## Read this before quoting it
- **No held-out split.** The corpus was visible during development, so these numbers overstate performance on unseen code. A probe with ordinary code found large gaps that the corpus had not shown.
- The corpus is small: some groups have only a handful of cases.
- `config` precision is 0.32, mostly because a list setting reports every enabled entry while the labels mark one.
- Hand-written cryptography: 0 of 4.
- Weak categories: jwt (F1 0.36), tls (0.44), config (0.38), typescript (0.71).
- Weak fields among matched findings: padding 0/9 (mostly naming: `RSAES-PKCS1-v1_5` against `PKCS1v15`; AES padding in Java and RSA padding in Node are really missing), flags 0.51, hash 8/13, key size 16/24.

## Full strict report
```
Score: strict mode (line tolerance 0), the headline number
Labels:   208 cases (178 TP, 29 TN, 1 UNK) in 12 directories
Findings: 185 read, 184 scored (181 resolved, 1 ambiguous, 2 unknown); 1 ignored (1 corpus metadata files, 0 outside the corpus)

Overall (micro): TP 151  FP 30  FN 27  precision 0.834  recall 0.848  F1 0.841
Macro by language: precision 0.887  recall 0.839  F1 0.853  (12 groups)
Macro by category: precision 0.815  recall 0.841  F1 0.781  (22 groups)

By language
                      TP    FP    FN    prec recall     F1
  c                   12     0     4   1.000  0.750  0.857
  config              10    21     6   0.323  0.625  0.426
  cpp                  5     0     2   1.000  0.714  0.833
  csharp              12     1     4   0.923  0.750  0.828
  go                  17     1     1   0.944  0.944  0.944
  java                18     1     0   0.947  1.000  0.973
  javascript          15     3     1   0.833  0.938  0.882
  manifests           15     0     0   1.000  1.000  1.000
  pem                  7     0     0   1.000  1.000  1.000
  python              25     1     4   0.962  0.862  0.909
  rust                10     0     3   1.000  0.769  0.870
  typescript           5     2     2   0.714  0.714  0.714

By category
                      TP    FP    FN    prec recall     F1
  (unlabelled)         0     2     0   0.000    n/a  0.000
  comment-only         0     0     0     n/a    n/a    n/a
  composite            5     1     0   0.833  1.000  0.909
  concat               1     0     0   1.000  1.000  1.000
  config               3     7     3   0.300  0.500  0.375
  config-driven        0     0     0     n/a    n/a    n/a
  constant-var         2     0     0   1.000  1.000  1.000
  direct              63     1     8   0.984  0.887  0.933
  handwritten          0     0     4     n/a  0.000  0.000
  jwt                  2     4     3   0.333  0.400  0.364
  kdf                  4     0     0   1.000  1.000  1.000
  manifest            15     0     0   1.000  1.000  1.000
  near-miss            6     0     0   1.000  1.000  1.000
  non-security         1     0     0   1.000  1.000  1.000
  pem                  7     0     0   1.000  1.000  1.000
  pq                   7     1     2   0.875  0.778  0.824
  rng                 12     0     4   1.000  0.750  0.857
  signal              10     2     0   0.833  1.000  0.909
  test-dir             2     0     0   1.000  1.000  1.000
  tls                  6    12     3   0.333  0.667  0.444
  vendored             4     0     0   1.000  1.000  1.000
  wrapper              1     0     0   1.000  1.000  1.000

By primitive
                      TP    FP    FN    prec recall     F1
  (none)               0     0     0     n/a    n/a    n/a
  (unlabelled)         0     2     0   0.000    n/a  0.000
  ae                   9     0     1   1.000  0.900  0.947
  block-cipher        15     2     2   0.882  0.882  0.882
  drbg                12     0     4   1.000  0.750  0.857
  hash                36     0     2   1.000  0.947  0.973
  kdf                  4     0     0   1.000  1.000  1.000
  kem                  4     0     2   1.000  0.667  0.800
  key-agree            1     3     1   0.250  0.500  0.333
  library             15     0     0   1.000  1.000  1.000
  mac                  2     1     0   0.667  1.000  0.800
  other                0     0     1     n/a  0.000  0.000
  pke                 23     0     4   1.000  0.852  0.920
  protocol            16    14     3   0.533  0.842  0.653
  signature           12     8     5   0.600  0.706  0.649
  stream-cipher        2     0     2   1.000  0.500  0.667

Field accuracy among matched findings (only fields the label states)
  context     150 / 151    0.993
  curve         3 / 4      0.750
  evidence    149 / 151    0.987
  flags        77 / 151    0.510
  hash          8 / 13     0.615
  key_bits     16 / 24     0.667
  mode         20 / 21     0.952
  padding       0 / 9      0.000
  primitive   136 / 151    0.901
  flags (set-level): expected 172, reported 205, agreed 142  precision 0.693  recall 0.826

Coverage: 157 of 178 answerable cases got a resolved answer (0.882); recall on resolved 0.962
Answerable outcomes: matched 151, ambiguous 1, abstained 1, wrong 6, missed 19
True negatives: 0 of 29 TN cases got a finding (rate 0.000), 0 false-positive findings
Unknown cases: 1; correct abstention 1 (1.000), ambiguous 0, guessed 0, silent 0
```
