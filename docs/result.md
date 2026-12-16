# Results as of 2026-12-10

Measured on the current source, on one Windows 11 machine.

## In short

- Of the 20 problems found on real code, 18 are fixed. Hand-written detection is
  built but untested on its own. The release checks have not been run.
- `go vet`, `go test` (both builds), and the knowledge check pass.
- On the labelled test set the tool finds 162 of 178 uses, with 28 false alarms.
- **A clean report does not mean a project has no weak cryptography.**

## The 20 problems

| # | Problem | State |
|---|---|---|
| 1 | Indirect values not followed | fixed for variables, fields and parameters; limited across files |
| 2 | Misuse not checked | fixed, with gaps (see below) |
| 3 | Hand-written encryption not detected | detector built; no tests or schema docs of its own |
| 4–12 | Missing names and rules, values lost, scripts and config lists not read | fixed |
| 13–16 | Noise and wrong fields | fixed |
| 17 | Only a NIST policy | added `bsi`, `eu`, `uk`. No CNSA 2.0: the NSA documents refused download |
| 18 | Unconfirmed facts | entities 32 → 10; about 510 binding sources still marked `verify` |
| 19 | A rule for a .NET method that does not exist | removed (costs one corpus match) |
| 20 | Release and safety checks never run | **not done** |

## Labelled test set

208 cases in 12 directories (`..\test_repos`). Strict scoring: the finding must be
on the labelled line.

| | Before stage 15 | Now |
|---|---|---|
| Found | 155 | 162 of 178 |
| Missed | 23 | 16 |
| False alarms | 31 | 28 |
| Precision / recall | | 0.853 / 0.910 |
| F1 | 0.852 | 0.880 |

None of the 29 "should not be reported" cases got a finding.

| Language | Found | False alarms | Missed |
|---|---|---|---|
| c | 14 | 1 | 2 |
| config | 12 | 20 | 4 |
| cpp | 7 | 0 | 0 |
| csharp | 12 | 1 | 4 |
| go | 18 | 1 | 0 |
| java | 18 | 1 | 0 |
| javascript | 15 | 3 | 1 |
| manifests | 15 | 0 | 0 |
| pem | 7 | 0 | 0 |
| python | 28 | 0 | 1 |
| rust | 10 | 0 | 3 |
| typescript | 6 | 1 | 1 |

Most false alarms are in config files, largely because every entry of a cipher
list is reported and the labels name only some.

## OWASP Benchmark 1.2 (Java)

| Category | Found | False alarms |
|---|---|---|
| Weak cipher | 130 of 130 | 0 |
| Weak random | 218 of 218 | 0 |
| Weak hash | 89 of 129 | 0 |

The other 40 weak hashes are reported as `ambiguous`: a properties file and the
code's default disagree.

## CryptoAPI-Bench (Java, harder shapes)

| Category | Found |
|---|---|
| Broken cipher | 25 of 30 |
| Broken hash | 20 of 24 |
| ECB mode | 4 of 6 |
| Weak public-key size | 2 of 5 |
| Plain HTTP | 6 of 6 |
| Weak random | 1 of 1 |
| Certificate check disabled | 3 of 3 |
| Hostname check disabled | 1 of 1 |
| Hard-coded PBE password | 5 of 8 |
| Hard-coded key store password | 4 of 7 |
| Static IV | 4 of 8 |
| Static salt | 3 of 7 |
| Low PBE iteration count | 3 of 7 |
| Hard-coded key | 2 of 8 |
| Predictable seed | 3 of 13 |
| Raw socket without hostname check | 0 of 1 |

The broken cipher, broken hash and ECB rows also show many "false alarms" (10 of
13 correct cases). Those cases write a weak algorithm and then replace it on a
branch. The weak call is in the code, so it is reported.

## 28 public projects

- No crashes. The slowest project took about 15 seconds.
- 103 of 162 algorithms in the family tests appeared at least once. Some were not
  in these projects at all, so this is not a detection rate.
- Hybrid post-quantum key exchange: 0 of 9 seen.

## Hand-written cryptography

- All 4 labelled cases are found.
- 98 findings in 8 of the 28 projects (OpenSSH, libsodium, Crypto++, Go's
  x/crypto and CIRCL, PyCryptodome, crypto-js, forge).
- False-alarm check: in the Go and Python standard libraries, outside Go's crypto
  packages, there is one hit and it is a real ChaCha.

Found: AES, DES, Blowfish, SM4, MD2, MD5, SHA-1, SHA-2, SHA-3, SM3, ChaCha,
Salsa20, RC4, HMAC, ML-KEM, ML-DSA, repeating-key XOR, ECB built in a loop.

Missed: invented ciphers, RSA and elliptic-curve arithmetic, Poly1305 and several
less common algorithms, code that computes its tables while running (crypto-js
AES and MD5), disguised code.

## How far to trust these numbers

The labelled set and CryptoAPI-Bench were read while fixing their failures, so
both overstate how well the tool does on new code. The fingerprints for
hand-written code were adjusted after looking at the public projects. There is no
held-out benchmark.

## Not done

- Tests and fuzzing for the hand-written detector; its data file is not in
  `docs/KNOWLEDGE_SCHEMA.md`.
- `go test -race`, `govulncheck`, a lint of `ci.yml`, `goreleaser check`. CI has
  never run.
- Before a release (maintainer only): choose the repository, create the data
  signing keys, set the data and feedback URLs, deploy the feedback worker, fill
  in the contact details in `PRIVACY.md`, check the product name.

## Engine restructure (branch `refactor/engine`, 2026-12-15)

The scanner was restructured without changing what it reports. On the frozen
benchmark (labelled corpus, audited repository, about 36 real repositories and
the four large products) every output file is byte-identical to the run before
the restructure: corpus strict TP 161, FP 29, FN 17 (precision 0.847, recall
0.904, F1 0.875), audited repository 547 of 648 lines. Nothing improved and
nothing got worse. Go tests pass in both builds. Hard-coded language branches
fell from 229 to 51, crypto names in code from 138 to 90, magic limits from 97
to 29; the full table is in `D:\Encryp\Encryp\_workspace\refactor\metrics.md`. Not run: `-race`,
CI, Linux and macOS. Not started: the detection improvements (Swift and Dart
bindings, Scala and Groovy syntax, cross-file helper calls for C#, PHP, Ruby and
Rust, the C++ digit separator `1'000`).

## Reproduce

```
go test ./... -count=1
go run . scan ..\test_repos --format json --rel-to ..\test_repos --output findings.json
go run . score --truth ..\test_repos --findings findings.json
bash tools/fetch_real_repos.sh      # latest commits; ..\real_repos\fetched.tsv has the measured ones
go build -o inv.exe .
python -I tools/real_repo_report.py inv.exe ..\real_repos report
```
