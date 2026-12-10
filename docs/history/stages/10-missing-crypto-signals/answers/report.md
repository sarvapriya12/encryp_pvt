# Stage 10 report: missing-crypto and insecure-configuration signals

## What was built

- **Rule schema in data** (`data/knowledge/signals.json`, additive, `schema_version` 1): 9 signals, 67 patterns, 4 host classes. A pattern selects observations (kind, language, symbol or key) and tests their arguments or value (equals, tokens, regex, not-regex, URL scheme, import, name hint). Loader validation in `internal/core/knowledge/signals.go` (wording, flags, regexes, host class ids, ...). Schema documented in `docs/KNOWLEDGE_SCHEMA.md`.
- **Engine** `internal/core/signals` (stdlib only, no API names in code, enforced by a test): `New(kb)`, `MatchFile(obs, ctxTag, covered)`, `MatchFileHits`. Import-aware symbol matching (single and wildcard imports), URL parsing with host classes (`net/url`, `net/netip`), composite-literal de-duplication (a Go field is reported once), evidence without URL credentials or queries, de-duplication, test/vendored context carried.
- **Integration**: `scan.Options.NoSignals` (default off = signals on), the pass in `scan.Run` (per file, after the algorithm match, no extra read), `Stats.Signals`, `--no-signals` in `encryp-inv scan`, text output line `signal: possible ...`. `--no-signals` output equals the pre-stage output byte for byte on the corpus.
- **Tests** (`tests/core/signals_*_test.go`, fixtures in `tests/core/testdata/signals/`): exact per-file hit sets, every pattern fires somewhere and every signal has a positive and a negative fixture, false-positive guard tables, redaction, wording/flags/schema validity, deferral, weak-RNG hint, contexts, `--no-signals`, data validation and backward compatibility, corpus check, engine-knows-no-names tripwire, fuzz.

## Rules (signal id: patterns by family)

| Signal | Flags | Severity / confidence | Patterns |
|---|---|---|---|
| signal-plaintext-http | missing-crypto | medium / medium | whole `http://` URL as a call argument, a constant/literal/field value (9 code languages), or a config value |
| signal-plaintext-ftp | missing-crypto | medium / medium (client: low) | `ftp://` URL (3 shapes), Python `ftplib.FTP`, Java `FTPClient` |
| signal-plaintext-telnet | missing-crypto | medium / medium | `telnet://` URL (3 shapes), Python `telnetlib.Telnet`, Java `TelnetClient` |
| signal-plaintext-ldap | missing-crypto | low / low | `ldap://` URL (3 shapes) |
| signal-tls-verification-disabled | insecure-config, missing-crypto | high / high (inline Java managers: low; lambda: medium) | Go `InsecureSkipVerify: true`; Python `verify=False`, `_create_unverified_context`, `CERT_NONE`, `check_hostname`/`verify_mode` assignments; Java allow-all lambda, `NoopHostnameVerifier`/`ALLOW_ALL_HOSTNAME_VERIFIER`/`TrustAllStrategy`, inline `X509TrustManager`/`HostnameVerifier`; JS/TS `rejectUnauthorized: false` (field, argument, options object), `NODE_TLS_REJECT_UNAUTHORIZED=0`; C# validation callbacks that return true; C/C++ `SSL_VERIFY_NONE`, libcurl `VERIFYPEER/VERIFYHOST 0`; Rust `danger_accept_invalid_certs/hostnames(true)`; config `verify_certificates: false` style keys and `insecure_skip_verify: true` style keys |
| signal-deprecated-tls-version | insecure-config, deprecated | medium / high, defers to algorithm findings | Go `Min/MaxVersion`; Python protocol constants and `TLSVersion`; Java `SSLContext.getInstance`, `setEnabledProtocols`; JS/TS `minVersion`/`secureProtocol`; C `SSLv3_method` family and `SSL_CTX_set_min_proto_version`; C# `SslProtocols`/`SecurityProtocolType`; config protocol lists, minimum-version keys |
| signal-jwt-alg-none | insecure-config, weak | high / high, defers | Python `algorithm="none"` and `algorithms=[..."none"]`; JS/TS `algorithm: "none"`; Go `SigningMethodNone`; Java `Algorithm.none()`, `SignatureAlgorithm.NONE`; config `jwt.algorithm=none` |
| signal-weak-randomness | missing-crypto, weak | low / low, defers, needs a name hint | Python `random.*`, Go `math/rand`, Java `Random`/`Math.random`, JS `Math.random`, C `rand`, C# `System.Random` |
| signal-cleartext-listener-config | missing-crypto | low / low | nginx `listen 80` without ssl, `ssl.enabled=false`, `use_tls=no` style keys |

## Before / after (strict; full tables and lenient in `scores.md`)

| | TP | FP | FN | P | R | F1 |
|---|---|---|---|---|---|---|
| whole corpus before | 56 | 4 | 122 | 0.933 | 0.315 | 0.471 |
| whole corpus after | 59 | 4 | 119 | 0.937 | 0.331 | 0.490 |
| go+python+java before | 56 | 4 | 9 | 0.933 | 0.862 | 0.896 |
| go+python+java after | 59 | 4 | 6 | 0.937 | 0.908 | 0.922 |

Rows: go 16/1/2 -> 17/1/1, java 17/1/1 -> 18/1/0, python 23/2/6 -> 24/2/5. Categories: signal 1/0/9 -> 3/0/7, tls 2/0/7 -> 3/0/6, jwt 1/1/4 unchanged. Lenient: whole corpus 57/3/121 -> 60/3/118.

## Deviations from the plan and the brief

- Config-value `.invalid` hosts are NOT excluded (the corpus labels such a value a TP); code literals exclude them. See decisions.md 5 and open-questions.md 1.
- Deprecated-version, JWT-none and weak-RNG signals defer to algorithm findings on the same line (the bindings already report them; otherwise one duplicate FP per case). They add coverage only where bindings are silent.
- The weak-RNG rule is name-hint based and low confidence (decision 4).
- Signals name no algorithm, so cases whose label expects an algorithm (`TLS 1.0`, `none`) are not helped by them.
- All data sources carry `verify: true` (no network in this session).

## Unreachable until the Codex readers land

c, cpp, javascript, typescript, rust, csharp and config patterns (33 of the 67 patterns, plus the shared URL patterns for those languages) and the three Python attribute patterns are tested on hand-written observations only; see open-questions.md 2 to 4 for the exact shapes assumed and the corpus labels they should hit (c-verify-none, js-reject-unauthorized, cs-trust-all, rs-accept-invalid-certs, cfg-yaml-verify-off, cfg-yaml-http-endpoint, cfg-nginx-http-redirect).

## Files

Code: `internal/core/signals/signals.go`, `match.go`, `host.go`; `internal/core/knowledge/signals.go` (extended); `internal/core/scan/scan.go` and `run.go` (Options.NoSignals, Stats.Signals, the pass); `internal/commands/scan.go` (`--no-signals`, usage, text description of a signal).
Data and docs: `data/knowledge/signals.json`, `data/knowledge/LOCK.json`, `docs/KNOWLEDGE_SCHEMA.md` (signals section).
Tests: `tests/core/signals_test.go`, `signals_guard_test.go`, `signals_data_test.go`, `signals_fuzz_test.go`; `tests/core/testdata/signals/` (`expect.json`, `go/`, `python/`, `java/`, `obs/`: 18 fixture files).
Answers: `report.md`, `verification.md`, `decisions.md`, `open-questions.md`, `scores.md`, `tools/signals_data_generator.go.txt` (the program that wrote `signals.json`, kept as text so it is not compiled; the JSON is the source of truth afterwards) and `tools/expect_generator.go.txt` (wrote the first `expect.json`, whose hits were reviewed by hand before they were committed to the fixture).

## Notes for brain.md

- Stage 10 done for go/python/java; signals are data in `signals.json` (schema in KNOWLEDGE_SCHEMA.md), engine `internal/core/signals`, `scan --no-signals`. Run `go run . knowledge lock` after editing the data.
- New language readers need no engine work: check the observation shapes in open-questions.md 3 and fix the patterns in data; then replace the hand-written `obs/*.json` fixtures by real files.
- Three signals defer to algorithm findings; they only fire where bindings are silent (config files, unbound APIs).
- Decision needed: `.invalid` in configuration values (open-questions.md 1).
- Scorer greedy pairing is still order-dependent on same-line labels (open-questions.md 5).
