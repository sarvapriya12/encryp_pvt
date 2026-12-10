# Using encryp-inv

`encryp-inv` reads the files of a repository and reports where cryptography is used. It never runs the code it scans, and scanning never uses the network.

## Scan

```
encryp-inv scan                      # the current directory, text report
encryp-inv scan ../service --stats
```

The text report is a table of findings followed by an **ADVICE** list, most urgent first.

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
encryp-inv scan --format json   --output findings.json   # schema: docs/FINDINGS_SCHEMA.md
encryp-inv scan --format sarif  --output results.sarif   # SARIF 2.1.0
encryp-inv scan --format cbom   --output cbom.cdx.json   # CycloneDX 1.7
```

## Fail a CI job

```
encryp-inv scan --fail-on weak       # exit 1 on weak or deprecated use
encryp-inv scan --fail-on quantum    # also on quantum-vulnerable use
```

Exit codes: 0 ok, 1 findings, 2 usage error, 3 runtime error, 130 interrupted.

### Accept what you already have

```
encryp-inv scan --write-baseline .encrypinv-baseline.json
encryp-inv scan --baseline .encrypinv-baseline.json --fail-on weak
```

Single findings can be suppressed in a comment or in `.encrypinv-suppressions`, each with a reason. Suppressed findings stay in the report. `encryp-inv help scan` gives the syntax.

## Policy

```
encryp-inv scan --policy nist --as-of 2032-01-01
encryp-inv scan --include-unverified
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
encryp-inv knowledge resolve sha512_256
encryp-inv knowledge show RSA
```

## Update the knowledge data

The data is built into the binary. `encryp-inv data` can replace it with a newer signed bundle; nothing is downloaded unless you ask. Release keys and URLs are not set up yet, so `data update` is off. See `docs/DISTRIBUTION.md`.

## Shell completion

```
encryp-inv completion bash|zsh|fish|powershell
```
