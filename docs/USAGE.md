# Using encrypp-inv

`encrypp-inv` reads the files of a repository and reports where cryptography is used. It never runs the code it scans, and scanning never uses the network.

```mermaid
flowchart LR
  I[encrypp-inv scan] --> F[Findings and advice]
  F --> O[Report on stdout: text, JSON, SARIF, CBOM]
  F --> X{Exit code}
  X -- 0 --> N[Nothing at or above --fail-on]
  X -- 1 --> Y[Findings at or above --fail-on]
  X -- 2 --> U[Usage or config error]
  X -- 3 --> RE[Runtime error]
```

## Scan

```
encrypp-inv scan                      # the current directory, text report
encrypp-inv scan ../service --stats
```

The text report is a table of findings followed by an **ADVICE** list, most urgent first.

Use `--show-trace` to print each finding's bounded source path. JSON includes
`trace` and `trace_status` without this flag. `anchor-only` means the scanner
recognized a use but did not establish a value path; `supporting` shows one
source-located path; `representative` means alternatives exist; `truncated`
means the path exceeded the 32-step output limit. Paths do not include literal
values. They show supporting evidence rather than every feasible execution.

`coverage_files` in JSON lists every file visited by the walker. A `read`
status means its reader completed, not that every cryptographic operation was
recognized. `partial` and `skipped` files also appear in `coverage_gaps`.
Text shows gap counts by reason; use `--show-coverage` to list every gap.
Source languages without a dedicated parser use a conservative qualified-call
reader and appear as `partial: lexical-calls-only`; it does not resolve arguments
or all syntax. Browser templates are `partial: embedded-script-only`, and source
files wrapped in a template suffix are `partial: template-syntax-only`.
HCL files are `partial: hcl-structure-limited`: simple resource headers and
assignments are observed, but nested expressions and dynamic values are not
fully interpreted.
The default scan caps file size at 1 MiB; `--max-size BYTES` sets a custom cap
and `--max-size -1` disables it. Large files read with a higher or disabled cap
not bounded by a streaming parser.

### Reading a finding

| Field | Meaning |
|---|---|
| status | `resolved` (the algorithm is known), `ambiguous` (candidates are listed), `unknown` (something cryptographic that could not be decided) |
| evidence | `mentioned` (a name or dependency), `called` (an API call, config value or parsed key), `verified` (backed by a proof-engine evidence file). `implemented` means the code carries the constants or shape of an algorithm written by hand |
| flags | `weak`, `deprecated`, `quantum-vulnerable`, `grover-reduced`, `pq-safe`, `hybrid-pq`; `missing-crypto` and `insecure-config` for signals |
| context | `security`, `test`, `vendored` and others; test and vendored code does not fail a run |

A finding is a lead to check, not proof of a vulnerability. No finding does not mean there is no cryptography.

## Output formats

```
encrypp-inv scan --format json   --output findings.json   # schema: docs/FINDINGS_SCHEMA.md
encrypp-inv scan --format sarif  --output results.sarif   # SARIF 2.1.0
encrypp-inv scan --format cbom   --output cbom.cdx.json   # CycloneDX 1.7
```

## Fail a CI job

```
encrypp-inv scan --fail-on weak       # exit 1 on weak or deprecated use
encrypp-inv scan --fail-on quantum    # also on quantum-vulnerable use
```

- Applied configuration settings gate `--fail-on`.
- Ambiguous findings gate `--fail-on` only on flags shared by all candidates.
- An allowlist gates by what it permits: a weak algorithm fails `weak`; a quantum-vulnerable one (such as RS256) fails `quantum` only.
- MD5, SHA-1 and other broken digests gate `--fail-on weak` even when the purpose is unknown (the finding says `"purpose": "unknown"`), except in test and vendored code.

Exit codes: 0 ok, 1 findings, 2 usage error, 3 runtime error, 130 interrupted.

### Accept what you already have

```
encrypp-inv scan --write-baseline .encrypinv-baseline.json
encrypp-inv scan --baseline .encrypinv-baseline.json --fail-on weak
```

Single findings can be suppressed in a comment or in `.encrypinv-suppressions`, each with a reason. Suppressed findings stay in the report. `encrypp-inv help scan` gives the syntax.

## Policy

```
encrypp-inv scan --policy nist --as-of 2032-01-01
encrypp-inv scan --include-unverified
```

| Profile | Source | Covers |
|---|---|---|
| `nist` (default) | NIST publications | algorithm and key-size rules, TLS versions, quantum transition |
| `bsi` | BSI TR-02102-1, version 2026-01 (Germany) | key sizes, SHA-1, 64-bit block ciphers, classical key agreement and signature end dates |
| `eu` | EU coordinated PQC roadmap, version 1.1 | quantum-vulnerable public-key mechanisms only |
| `uk` | NCSC PQC migration timelines | quantum-vulnerable public-key mechanisms only |

There is no CNSA 2.0 profile: the NSA documents could not be read. Each verdict carries its effective date, the source's wording and the source. `--as-of` shows what will be deprecated or disallowed on a later date. Rules that were not confirmed against a primary document apply only with `--include-unverified`.

## Declare your own wrappers

A `.encryp.yml` in the scanned directory declares wrapper functions, extra bindings, paths to ignore and the policy. A malformed file is exit code 2 with a line number.

## Look up an algorithm

```
encrypp-inv knowledge resolve sha512_256
encrypp-inv knowledge show RSA
```

## Inspect unknown findings

```
encrypp-inv unresolved findings.json                  # rule and reason summary from a saved scan
encrypp-inv unresolved --scan .                       # rescan offline in memory, rule and reason summary
encrypp-inv unresolved --scan . --names               # also list sanitised unknown algorithm names
```

`--names` requires `--scan` and prints only values from algorithm-name positions (truncating long names to 64 characters, replacing control characters, and redacting credentialed URLs and base64/hex blobs). Output goes to stdout with a notice on stderr that it contains text from the scanned source and should not be shared; `scan` JSON, SARIF and CBOM exports never include raw names.

## Update the knowledge data

The data is built into the binary. `encrypp-inv data` can replace it with a newer signed bundle; nothing is downloaded unless you ask. Release keys and URLs are not set up yet, so `data update` is off. See `docs/DISTRIBUTION.md`.

## Shell completion

```
encrypp-inv completion bash|zsh|fish|powershell
```

## Questions and limits

**Does it run my code?**
No. It reads files. The one exception is a flag you must pass yourself, `--verify-with`, which hands the repository to an external proof engine whose Go front end runs the Go tool chain.

**Does it send anything anywhere?**
Not when scanning. `feedback` sends a review you wrote and confirmed; `data update` downloads data when you ask; an update notice may check once a day on a terminal. `--offline` stops all of it. See [PRIVACY.md](../PRIVACY.md).

**Why is a finding `unknown`?**
The code does not say which algorithm is used, for example the name comes from an environment variable. The tool reports that rather than guessing.

**Why was my use of a library not found?**
The scanner only recognises the API calls listed in its binding data. Coverage is strongest for Go, Java and Python and thinner for C, C++, JavaScript, TypeScript, Rust and C#. For a file that imports a crypto library but has no recognised call, the import is reported as `unknown`.

**Does it find hand-written cryptography?**
Partly. It recognises well-known algorithms written by hand (by their published constants or the shape of their rounds), data XORed with a repeating key, and ECB built in a loop. It does not recognise a cipher someone invented, RSA or elliptic-curve arithmetic, code that computes its tables while running, or disguised code.

**Why does a config line produce several findings?**
A list such as `ssl_ciphers` enables every entry, so each is reported.

**Is a `quantum-vulnerable` finding urgent?**
Key establishment (RSA key transport, DH, ECDH) ranks high, because traffic recorded now could be decrypted later. Signatures rank medium. The dates in the NIST profile come from the named publications.

**Can I rely on it for compliance?**
Treat it as an inventory aid. Several facts in the data are marked unverified, and the `eu` and `uk` profiles cover only the quantum transition.
