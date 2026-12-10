# Stage 10 decisions

Each entry: the choice, the reason, the alternatives rejected.

## 1. Rules are data; the engine is generic

`data/knowledge/signals.json` holds 9 signals with 67 patterns (a pattern is "this observation kind, in these languages, with this symbol or key, whose argument or value passes this test"). `internal/core/signals` knows no API, host, protocol or library name; `TestSignalsEngineKnowsNoNames` fails if a code line of that package contains one.

Schema: additive extension of `knowledge.Signal` (`flags`, `severity`, `confidence`, `message`, `primitive`, `defer_to_algorithm`, `patterns`) plus a top-level `host_classes` list. `schema_version` stays 1; the old documentation-only shape (and the empty file) still loads (`TestSignalsDataBackwardCompatible`). Validation lives in the loader so `knowledge check` catches a bad regex, a wording violation or an unknown host class.

Rejected: one Go function per rule (puts API names in code); a mini expression language (more power than the readers' observations can use, harder to validate); reusing the bindings schema (bindings resolve an entity, signals do not name an algorithm).

## 2. Signals are separate findings, never merged with algorithm findings

Rule = signal id (`signal-...`), no `algorithm`, status `resolved`, flags `missing-crypto` and/or `insecure-config` (+ `weak`/`deprecated`), `primitive` `protocol` (`signature` for JWT, `drbg` for RNG), severity and confidence separate, evidence `called` (calls, config keys) or `mentioned` (literals, constants), a `detail` that opens with `possible missing protection` or `possible insecure configuration` and ends with `(evidence: ...)`. `--no-signals` removes exactly these findings (checked by hand: the corpus scan with --no-signals is byte-identical to the scan made before this stage, see verification.md).

Rejected: putting `insecure-config` onto the existing algorithm finding (changes algorithm findings, which this stage must not touch, and the labels `go-tls10-min` / `go-tls-insecure` want two findings on one line).

## 3. Deprecated TLS version, JWT none and weak RNG defer to the algorithm findings (`defer_to_algorithm`)

The bindings already report `tls.VersionTLS10`, `ssl.PROTOCOL_TLSv1`, `SSLContext.getInstance("TLSv1")`, `jwt.encode(algorithm="none")` and `math/rand`, `java.util.Random`, `random.*` as algorithm findings (flagged `deprecated` or `weak`). A signal on the same line would be a second finding for one label, i.e. one duplicate false positive per case in strict scoring (reasoned from the scorer, not measured: the rules were written deferring from the start). So these three signals are dropped on a line where an algorithm finding of the same file already sits, and fire where the bindings are silent: a spelling or API no binding covers, and configuration files until config bindings exist. The deferral is per signal in data, so `signal-tls-verification-disabled` does NOT defer (on line 65 of the Go fixture the `MinVersion` algorithm finding and the `InsecureSkipVerify` signal are both right).

Rejected: always emit (duplicates); never emit those rules (loses coverage of unbound spellings and of config files); copying the entity into the signal (would make the signal an algorithm finding).

## 4. Weak randomness: nominate only, conservative

Rule `signal-weak-randomness` needs BOTH a call to a general-purpose generator (data list: Python `random.*`, Go `math/rand`, Java `java.util.Random`/`Math.random`, JS `Math.random`, C `rand`/`random`, C# `System.Random`) AND a security-looking name: the enclosing function name or the source text of the call matches a data regex (token, nonce, secret, passw, salt, session, csrf, apikey, key and iv as whole words or camel-case parts). Confidence is always `low`. The data flow is not followed (the observation model has no assigned-to variable name), so `random.randint` in `def roll_dice()` is not nominated and `random.getrandbits` in `def session_token()` is. Limits: a variable named `token` in a function called `run` is missed; a function called `session_list` that shuffles is nominated. It defers to the bindings (decision 3), so on the corpus it adds nothing today. Not nominated: `SecureRandom`, `crypto/rand`, `secrets`, `os.urandom`.

Rejected: no weak-RNG rule (the brief lists it, and unbound generators exist); medium confidence (the name is a hint, not evidence); taint tracking (needs an observe extension: assignment targets, variable flow).

## 5. Host classes in data; `.invalid` is excluded in code, not in configuration values

Host classes (`loopback`, `documentation`, `invalid`, `xml-namespaces`) are data with sources and `review_by`; a name also covers its subdomains. Code patterns exclude all four; configuration patterns exclude all but `invalid`.

Why the split: the brief says no signal fires on RFC 2606/6761 example, invalid or test hosts, but the corpus labels `cfg-yaml-http-endpoint` (`http://payments.example.invalid/api`) as a TRUE POSITIVE and its https twin as the TN. Both cannot hold for configuration values. Code literals keep the full exclusion (this also keeps `requests.get("http://example.invalid/data", verify=False)` in `py-http-no-verify` from being reported twice: the `verify=False` signal is the labelled one). One data line flips it (`invalid` in `cfgHosts`); `TestSignalsURLGuards` pins the current behaviour with an explicit comment. **This deviates from the brief for configuration values: see open-questions.md, item 1.**

`example.com/.org/.net`, `.example`, `.test`, `.localhost`, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, loopback addresses, `0.0.0.0`, `::` are excluded everywhere. RFC 9637's 3fff::/20 is not included (not verified).

## 6. A URL signal needs one whole URL with a real host

The string must be one URL: no spaces (`"Connecting to http://x now"` is a sentence), a scheme in the rule, a host that parses (`http://%s/`, `http://${HOST}/`, `http://{host}`, `http://<h>`, `http://host:port/` and the bare prefix `"http://"` are not), not an XML namespace or schema host, not a `.dtd/.xsd/.xsl/.wsdl/.rdf/.owl/.ent` identifier (found on real code: `x/net` compares a doctype system id with an `http://www.ibm.com/.../*.dtd` URL). Evidence strings never carry URL credentials or the query string (`http://u:pw@h/p?t=1` becomes `http://h/p`); a test checks this.

Rejected: substring search for `http://` in any string (the whole-name rule of the project applies here too); excluding every `.invalid` host everywhere (decision 5).

## 7. Reader-conventions assumed for languages whose reader is not in this tree

Today only go, python, java are read. Patterns for c, cpp, javascript, typescript, rust, csharp and config assume the conventions documented in `observe` and in the stage 05 report: a call has `Symbol` and `Args` (keyword or field label in `Arg.Name`); an assignment or object-literal field is a `config-key` with the field in the last segment of `Symbol`; a configuration file line is a `config-key` with the dotted key as `Symbol` and the value text as `Value`; a lambda or inline value is a `literal`/`expression`. To stay robust when a reader picks the other shape, the JS pattern exists both as a `config-key` and as a `call` argument (named, and as an object-literal text matched by regex); C# has both a field and an argument form. Their tests use hand-written observations (`tests/core/testdata/signals/obs/*.json`). Whether the real readers emit those shapes is unverified (open-questions.md, item 3).

## 8. Stand-in for attribute assignments the Python reader does not emit

`ctx.check_hostname = False`, `ctx.verify_mode = ssl.CERT_NONE`, `ctx.minimum_version = ...` produce no observation today (the Python reader emits no config-key for an attribute assignment). The patterns exist in data (`python-check-hostname`, `python-verify-mode`, `python-version-attr`) and are tested with hand-written observations; they fire nothing on real Python until the reader emits those (open-questions.md, item 4).

## 9. Java inline `TrustManager` / `HostnameVerifier` are low confidence

The Java reader gives `new X509TrustManager()` and `new HostnameVerifier()` as calls but not the method bodies, so a trust-all manager cannot be told from a pinning one. Both are nominated with confidence `low` and a detail that says so. The lambda `(h, s) -> true` is `medium` and needs an import of `HostnameVerifier`, `HttpsURLConnection`, `javax.net.ssl.*`, Apache HttpClient or OkHttp in the same file (a `BiPredicate` lambda in a file that only imports `SSLContext` is not nominated; a test covers it).

## 10. Package choice: `net/netip` and `net/url`, never `net`

`tests/rules` forbids importing `net` outside datasync and feedback. IP and CIDR checks use `net/netip` (allowed as "harmless"), URL parsing `net/url`. Standard library only.

## 11. Anchoring and the `go-tls10-min` pairing

A signal is anchored at the observation that triggered it. In Go the trigger is the field's `config-key` (column 21 of line 65), so the finding sorts before the `MinVersion` algorithm finding (column 47) and the scorer's greedy pairing gives the signal label to the signal and the TLS label to the TLS finding. This works for the fixture's field order; it is a property of the scorer's pairing rule (nearest line, then canonical finding order, then label order), not something the signal engine can guarantee: `tls.Config{MinVersion: ..., InsecureSkipVerify: true}` in that order would again let the TLS finding take the signal label first. Not changed: the scorer is not this stage's file (open-questions.md, item 5).

## 12. Not done on purpose

- Algorithm confusion (RS256 key as HS256 secret): the corpus has no label and the call does not show it.
- Hard-coded secrets: excluded product scope.
- DB connections without TLS (`sslmode=disable`, `useSSL=false`), passwords stored or compared without a password hash, secrets written to logs (PLAN section 8 lists them; the stage brief did not): not built, no corpus label. Adding them is data plus fixtures.
- SSH daemon settings (`Protocol 1`, empty passwords): the corpus labels only algorithm lists there (bindings job).
- All sources in `signals.json` carry `verify: true`: written from memory, not opened in this session (no network). CWE and RFC numbers and titles are standard, but unconfirmed.
