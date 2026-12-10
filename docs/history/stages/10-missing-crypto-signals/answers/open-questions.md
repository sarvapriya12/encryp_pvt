# Stage 10 open questions

## Needs the user

1. **`.invalid` hosts in configuration values (deviation from the brief).** The brief says no signal fires on RFC 2606/6761 example, invalid or test hosts. The corpus labels `cfg-yaml-http-endpoint` (`http://payments.example.invalid/api`) as a TRUE POSITIVE (twin: https, TN). To keep that label reachable, configuration patterns do not exclude the `invalid` class, code patterns do (also what keeps `py-http-no-verify` from a duplicate finding). Decide: keep the split, exclude `.invalid` everywhere (the config TP is then unreachable by design and the label should change), or include it everywhere (then `requests.get("http://example.invalid/..", verify=False)` reports two signals on one line). One word in `data/knowledge/signals.json` (`exclude_hosts` of the three `*-value-config` patterns and the two code patterns of each URL signal).

## Unverified until the Codex readers land (stage 09 merge)

2. **Unreachable today.** Patterns for c, cpp, javascript, typescript, rust, csharp and config files are tested with hand-written observations only (`tests/core/testdata/signals/obs/*.json`): c-set-verify-none, c-curl-verify-off, c-method, c-min-version, c-rand, js-* (9 patterns), csharp-* (5), rust-accept-invalid, and every `config` pattern (URL values, verify-off, skip-verify, protocol lists, min versions, jwt algorithm, listen 80, ssl.enabled, use_tls). The corpus labels they should hit: c-verify-none, js-reject-unauthorized, cs-trust-all, rs-accept-invalid-certs, cfg-yaml-verify-off, cfg-yaml-http-endpoint, cfg-nginx-http-redirect, and (with config bindings) the cfg-* TLS and JWT labels, ts-jwt-none.
3. **Shapes the patterns assume** (re-check against the real readers; adjust data, not code): a call's `Symbol` ends in the method name (Rust `...danger_accept_invalid_certs`); a named argument or object-literal field carries its name in `Arg.Name` and/or appears as a `config-key` whose `Symbol` ends in the key, and an options object may also arrive as one expression argument (the JS patterns cover all three); a C# lambda assigned to `ServerCertificateCustomValidationCallback` arrives as `config-key` value text (`(_, _, _, _) => true`) or as an argument; a config file line is a `config-key` with the dotted key as `Symbol` and the whole value as `Value` (nginx `ssl_protocols TLSv1 TLSv1.1` as one value, `listen 80`; the draft config reader in the Codex copy also emits a `call` with the list items, which the signals ignore); `import` observations carry the module specifier (`jsonwebtoken`) as `Symbol`, which the JWT JS patterns need via `requires_import`; a comment or a `#` line never produces an observation.
4. **Python attribute assignments.** `ctx.check_hostname = False`, `ctx.verify_mode = ssl.CERT_NONE`, `ctx.minimum_version = ssl.TLSVersion.TLSv1` produce no observation from the Python reader (the Go reader gives a `config-key` for `x.F = v`). Three patterns wait for it (`python-check-hostname`, `python-verify-mode`, `python-version-attr`). Needs a reader change (stage 05 owner).

## Scorer and labels

5. **Greedy pairing still order-dependent.** `go-tls10-min` is only freed because the signal (column 21, field `InsecureSkipVerify`) sorts before the TLS finding (column 47, field `MinVersion`). With the fields in the other order the scorer would pair the TLS finding with `go-tls-insecure` first and the signal would be unmatched. Read from `internal/core/score/score.go` (pairs sort by distance, finding order, label order; a label without an expected algorithm accepts any resolved finding); not reproduced with a swapped fixture. A scorer fix (prefer the label whose expected algorithm matches) is outside this stage.
6. **Flags on the `tls` labels.** The three reachable `tls` labels (go-tls10-min, java-tls10, py-tls10) expect `[deprecated, insecure-config]`; the bindings give `[deprecated]` for TLS-1.0 and the signal on the same line defers, so the flag field stays wrong on those cases (flags accuracy 25/59 overall). Either the label or the binding flags should change, or a decision that a deferred signal may add `insecure-config` to the algorithm finding.
7. **`py-jwt-none` / `ts-jwt-none` / `cfg-spring-jwt-none` expect algorithm `none`.** The entity is `JWS-none`. Not solvable in the signal layer (the signal deliberately names no algorithm).

## Unconfirmed facts

8. Every `sources` entry in `signals.json` (CWE-295, 319, 338, 347; RFC 1122, 2606, 3849, 4217, 4291, 4513, 5737, 6761, 7568, 8725, 8996; Namespaces in XML) is marked `verify: true`: written from memory, not opened here (no network). RFC 9637 (3fff::/20 documentation prefix) is not encoded for the same reason.
9. The list of XML/licence hosts (`xml-namespaces`) is a heuristic, not a standard; extend it as false positives appear.

## Scope gaps (data plus fixtures, no engine work)

10. Not built: DB connection without TLS (`sslmode=disable`, `useSSL=false`), passwords stored or compared without a password hash, secrets written to logs (PLAN section 8), SSH daemon settings, algorithm-confusion nominations (no corpus label), Rust `rustls` danger APIs, Go `ssh.InsecureIgnoreHostKey`.
11. Weak-randomness only follows names (decision 4): taint needs an assignment-target field in `observe`.
12. Signal fingerprints use rule, file, function and order of appearance (finding.Finalize); two plain http:// endpoints in one function are told apart by order, so removing the first one renames the second one's fingerprint.
13. `datasync` test `TestFetchTimesOutOnSlowServers` failed once in a full `go test ./...` under load and passed on rerun (timing, not touched by this stage).
