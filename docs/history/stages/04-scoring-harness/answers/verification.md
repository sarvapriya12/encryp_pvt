# Stage 04 verification

Run from `D:\Encryp\Encryp` on Windows 11, Go 1.26.7, 2026-12-09, after stages 01 (knowledge), 02/03 (walk) and 12 (feedback) had landed in the same tree. Results are real output, not paraphrase.

## Gate

```
$ gofmt -l .
(no output)

$ go vet ./...
(no output, exit 0)

$ go test ./... -count=1
?   	encrypinv	[no test files]
?   	encrypinv/data	[no test files]
?   	encrypinv/internal/commands	[no test files]
?   	encrypinv/internal/core/finding	[no test files]
?   	encrypinv/internal/core/knowledge	[no test files]
?   	encrypinv/internal/core/observe	[no test files]
?   	encrypinv/internal/core/score	[no test files]
?   	encrypinv/internal/core/walk	[no test files]
?   	encrypinv/internal/feedback	[no test files]
?   	encrypinv/internal/utils	[no test files]
ok  	encrypinv/tests/commands	6.702s
ok  	encrypinv/tests/core	42.412s
ok  	encrypinv/tests/feedback	6.643s
ok  	encrypinv/tests/rules	3.594s
ok  	encrypinv/tests/utils	2.958s
```

`go test -race` was not run (cannot run on this machine, see CLAUDE.md); no race-freedom is claimed.

The real-corpus tests (`TestScoreRealCorpus*`) ran and passed (not skipped) against `D:\Encryp\test_repos`: `go test ./tests/core -run ScoreRealCorpus -v` printed PASS for Perfect, Empty, Noisy, NearMiss and Loads.

## The four golden tests

Small hand-written corpus `tests/core/testdata/score/corpus` (12 labels: 8 TP, 3 TN, 1 UNK, two directories, one same-line pair) with four findings files and byte-compared golden reports (`*.report.golden.json`, rewritten only with `go test ./tests/core -run Score -update-score`), plus explicit numeric assertions so a regenerated golden file cannot hide a bug:

| File | Result asserted |
|---|---|
| `perfect.findings.json` | TP 8, FP 0, FN 0, every group precision and recall 1.0, every field accuracy 1.0, UNK abstained |
| `empty.findings.json` | TP 0, FN 8, recall 0, F1 0, precision undefined (null); UNK counted as silent, not as abstention |
| `noisy.findings.json` | TP 8, FP 5 (1 guess on the UNK line, 2 on TN lines, 1 unlabelled, 1 duplicate), FN 0; one finding in `beta/cases.json` ignored as corpus metadata |
| `nearmiss.findings.json` | SHA-512/256 reported as SHA-256: TP 7, FP 1, FN 1, outcome `wrong`, in category near-miss; lenient mode does not rescue it |

The same four shapes are repeated on the real 208-case corpus in `tests/core/score_corpus_test.go`: perfect (all 12 languages, all categories and primitives 1.0, both tolerances), empty (recall 0 on every language, no crash), noisy (FP = one per TN case + one guess + one stray), near-miss (all 6 near-miss cases reported as SHA-256 give TP 172, FP 6, FN 6).

## CLI on the real corpus

A perfect findings file was generated from the 208 `ground_truth.jsonl` files (one resolved finding per TP case with all labelled fields, one `unknown` for the single UNK case, nothing on TN lines). It is kept at `stages/04-scoring-harness/answers/perfect-real-corpus.findings.json` (179 findings).

```
$ go run . score --truth D:/Encryp/test_repos --findings perfect-real-corpus.findings.json
Score: strict mode (line tolerance 0), the headline number
Labels:   208 cases (178 TP, 29 TN, 1 UNK) in 12 directories
Findings: 179 read, 179 scored (178 resolved, 0 ambiguous, 1 unknown)

Overall (micro): TP 178  FP 0  FN 0  precision 1.000  recall 1.000  F1 1.000
Macro by language: precision 1.000  recall 1.000  F1 1.000  (12 groups)
Macro by category: precision 1.000  recall 1.000  F1 1.000  (21 groups)

By language
                      TP    FP    FN    prec recall     F1
  c                   16     0     0   1.000  1.000  1.000
  config              16     0     0   1.000  1.000  1.000
  cpp                  7     0     0   1.000  1.000  1.000
  csharp              16     0     0   1.000  1.000  1.000
  go                  18     0     0   1.000  1.000  1.000
  java                18     0     0   1.000  1.000  1.000
  javascript          16     0     0   1.000  1.000  1.000
  manifests           15     0     0   1.000  1.000  1.000
  pem                  7     0     0   1.000  1.000  1.000
  python              29     0     0   1.000  1.000  1.000
  rust                13     0     0   1.000  1.000  1.000
  typescript           7     0     0   1.000  1.000  1.000
  (by category and by primitive: all groups with a defined metric are 1.000)

Field accuracy among matched findings (only fields the label states)
  context     178 / 178    1.000
  curve         6 / 6      1.000
  evidence    178 / 178    1.000
  flags       178 / 178    1.000
  hash         15 / 15     1.000
  key_bits     25 / 25     1.000
  mode         24 / 24     1.000
  padding      13 / 13     1.000
  primitive   178 / 178    1.000
  flags (set-level): expected 205, reported 205, agreed 205  precision 1.000  recall 1.000

Coverage: 178 of 178 answerable cases got a resolved answer (1.000); recall on resolved 1.000
Answerable outcomes: matched 178, ambiguous 0, abstained 0, wrong 0, missed 0
True negatives: 0 of 29 TN cases got a finding (rate 0.000), 0 false-positive findings
Unknown cases: 1; correct abstention 1 (1.000), ambiguous 0, guessed 0, silent 0
exit=0
```

(The by-category and by-primitive tables were shortened here; the full output has 21 category rows and 15 primitive rows, every defined metric 1.000, `comment-only`, `config-driven` and `(none)` show `n/a` because they have no TP labels.)

Empty findings file (`{"schema":"encryp-inv/findings/v0","findings":[]}`), same truth:

```
Overall (micro): TP 0  FP 0  FN 178  precision n/a  recall 0.000  F1 0.000
```
exit 0.

`--json --bootstrap 200` on the perfect file: exit 0, 95% intervals precision [1, 1], recall [1, 1] (the perfect file has no variation to resample).

Invalid input:

```
$ go run . score --truth D:/Encryp/test_repos --findings nope.json
error: cannot open findings file: open nope.json: The system cannot find the file specified.
(exit status 2)
```

## Not verified

- `-race` (not runnable locally).
- No scanner exists yet, so no real scanner output has been scored; all numbers above are from synthetic findings.
- macOS and Linux were not run.
