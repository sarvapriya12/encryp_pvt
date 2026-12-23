# Knowledge data schema (schema_version 1)

The knowledge base is JSON under `data/knowledge/`, embedded in the binary (`data/data.go`) and loaded by `internal/core/knowledge`. This page is the field-by-field contract. The loader rejects unknown fields, so a typo is an error, not a silent skip.

Every data file is one JSON object with `"schema_version": 1` at the top. A file with another value is rejected. Dates are `YYYY-MM-DD`. All files are UTF-8, LF or CRLF (the lock file hashes with CRLF folded to LF).

## Layout

```
data/knowledge/
  entities/*.json     entities: primitives, parameter sets, constructions, protocols, libraries
  relations.json      composed_of and replaced_by
  policies/*.json     policy profiles with dated rules (opinions, kept apart from facts)
  bindings/*.json     library bindings per language (data arrives with the language readers)
  signals.json        missing-crypto signals (candidates, never facts)
  LOCK.json           SHA-256 of every other data file
```

Facts (entities) and opinions (policy) are separate on purpose: a fact is neutral, cited and has `review_by`; a policy rule belongs to one profile (NIST, later CNSA 2.0, BSI...) and has an effective date.

A file outside these places is an error. Several files may sit in `entities/`, `policies/` and `bindings/`; IDs must be unique across all of them. A single `entities.json` at the root is also read (small test fixtures use it).

## Entities (`entities/*.json`)

```json
{"schema_version": 1, "entities": [ { ...entity... } ]}
```

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | Canonical name, unique. Also a lookup name. |
| `type` | string | yes | One of: `block-cipher stream-cipher mode aead composite-cipher hash xof mac kdf password-hash rng public-key signature composite-signature key-agreement kem composite-kem key-wrap padding curve protocol library` |
| `parent` | string | no | Another entity's `id` (is-a). A child inherits replacements and policy rules. No cycles. |
| `aliases` | [string] | no | Extra whole names. Resolved after `Normalize`. |
| `names` | {ecosystem: [string]} | no | Names used by one ecosystem, registered exactly like aliases (same global namespace, collision-checked). |
| `scoped_names` | {ecosystem: [string]} | no | Names that mean something only inside one ecosystem (JOSE `none`, `dir`, `ECDH-ES`). They resolve with `ResolveIn(ecosystem, name)` and never with `Resolve(name)`. |
| `sized_names` | {bits: [string]} | no | Whole names that also state a key size (`"256": ["aes-256-gcm"]`). Registered like aliases; the scanner reports that size. |
| `oids` | [string] | no | Dotted object identifiers; globally unique; syntax checked. |
| `quantum` | string | where it applies | `shor-vulnerable`, `grover-reduced`, `pq-safe`, `not-applicable`. A child inherits the nearest ancestor's value (`EffectiveQuantum`). `knowledge check` requires a value on every primitive type. |
| `status` | [string] | no | Neutral tags: `broken broken-collision deprecated legacy withdrawn prohibited-in-tls unauthenticated pattern-leaking insecure-by-design non-cryptographic backdoored unmaintained draft caution experimental`. |
| `security_bits` | int | no | Classical security strength where a document defines it. Omitted when unknown (0 is written only where the source says 0). |
| `key_bits` | [int] | no | Key sizes the primitive defines. |
| `output_bits` | int | no | Digest size. |
| `notes` | string | no | Short, factual. |
| `sources` | [source] | yes, at least one | See below. |
| `verify` | bool | no | Fact not confirmed against a primary document. Derived: it is true if any source has `verify`. |
| `review_by` | date | yes | When a human must re-check the entry. |

`ecosystem` is one of `jca jose tls ssh openssl hashlib go node dotnet rustcrypto x509 pkcs python ietf webcrypto cng erlang other`.

### Source

`{"title": "...", "url": "https://...", "accessed": "YYYY-MM-DD", "verify": true}`. `title`, `url` (http or https) and `accessed` are required. `verify: true` means this source was not read in primary form for this fact (secondary summary, not fetched, or only partly read). An entity with such a source is `Verify` and is left out of verdicts by default.

### Names and aliases

Lookup is by whole name: `Normalize` lowercases, trims, and maps `_` and space to `-`. Nothing else is removed, so `SHA-2256` never equals `SHA2-256`. Every accepted spelling that differs further (for example `SHA256` for `SHA-256`) is listed in `aliases` or `names`. Two entities may never share a normalised name (load error). Never put a name in the data because it is a substring of something; near-miss names (SHA-512/256 and SHA-256, SHA3-256 and Keccak-256, HMAC-MD5 and MD5, pycrypto and pycryptodome) are separate entities.

## Relations (`relations.json`)

```json
{"schema_version": 1,
 "composed_of": [{"id": "SHA256withRSA", "parts": [{"entity": "SHA-256", "role": "hash"}, {"entity": "RSA", "role": "sign"}]}],
 "replaced_by": [{"from": "RSA", "role": "key-agree", "to": ["ML-KEM-768"], "verify": true, "notes": "..."}]}
```

- `composed_of`: at least two parts, each a known entity with a role; one composition per entity; no self reference. Part order is kept.
- `replaced_by`: keyed by (`from`, `role`). `role` is one of `encrypt decrypt sign verify key-agree hash mac kdf rng unknown`; `verify` can describe an algorithm-unknown authentication check, while `unknown` covers a protocol call that may perform different operations. One rule per pair. `to` lists known entities and never an entity tagged `broken`, `broken-collision`, `deprecated`, `withdrawn`, `legacy`, `backdoored` or `prohibited-in-tls`. A child inherits its parent's rule unless it has its own for that role (`ReplacedBy`). `verify: true` marks advice that rests on an unconfirmed reading.

## Policy (`policies/*.json`)

```json
{"schema_version": 1, "profiles": [
  {"id": "nist", "title": "...", "description": "...", "rules": [
    {"id": "nist-ecdsa-sign-deprecated-2030", "subject": "ECDSA", "role": "sign", "kind": "deprecated",
     "effective": "2031-01-01", "as_stated": "Deprecated after 2030", "status": "verified",
     "sources": [...], "review_by": "2027-03-01", "notes": "..."}]}]}
```

| Field | Meaning |
|---|---|
| `id` | Unique across all profiles. |
| `subject` | Entity `id`; the rule also applies to its descendants (`RulesFor`). |
| `role` | Optional; limits the rule to one role. |
| `kind` | `deprecated disallowed legacy-use min-key-bits min-security-bits min-iterations recommended required`. |
| `value` | Positive integer, only for `min-key-bits`, `min-security-bits` and `min-iterations`. |
| `effective` | First day the rule applies. "After 2030" is `2031-01-01`; `as_stated` keeps the document's words. For a rule already in force when its document was published, the publication month is used and `notes` says so. |
| `status` | `verified` (read in primary form; needs at least one source without `verify`) or `unverified`. Unverified rules are excluded from verdicts unless the caller passes `IncludeUnverified`. |

## Bindings (`bindings/*.json`)

A binding maps one library API symbol to an entity (or to an argument that names one).

```json
{"schema_version": 1, "bindings": [{
  "id": "java-cipher-getinstance", "language": "java", "library": "javax.crypto", "symbol": "Cipher.getInstance", "role": "encrypt",
  "entity_from": {"arg": 0, "parse": "transformation"},
  "params": [{"arg": 1, "as": "key-bits"}],
  "tests": {"positive": [{"code": "Cipher.getInstance(\"AES/GCM/NoPadding\")", "expect": "AES-GCM"}],
            "negative": [{"code": "other.getInstance(x)", "expect": "none"}]},
  "sources": [...], "review_by": "2027-03-01"}]}
```

- `language`: any source language ID in `internal/core/lang/table.go`, plus `config`. A binding with `match: "member-name"` may use `*` to cover every supported language.
- `match: "member-name"` is reserved for algorithm-unknown security controls whose exact terminal call name states the operation, such as `validate_otp`. It matches calls only, after exact library bindings have been tried. It requires `unknown_reason` and `operation_kind: "security-control"`; findings are low confidence and explain that the name is the evidence. The default remains import-qualified exact-symbol matching.
- `unknown_reason` may replace entity selection for a known security operation whose algorithm cannot be established from the call. A named library binding keeps high confidence in the operation; a `member-name` binding does not.
- Exactly one of `entity` (a fixed entity), `entity_from` (`arg` index and `parse`), `entity_candidates` or `params_only: true`.
- `entity_from.arg` and `params[].arg` are positional indexes. Since the scanner step 5 each also takes an optional `name`, the keyword the argument has in languages that have keyword arguments (Python). A rule with a `name` reads the argument with that keyword first, then the positional index (only when that position is not itself a keyword argument). `arg: -1` means keyword-only and requires a `name`. All of this is additive: a binding without `name` behaves as before, and `schema_version` stays 1.
- `entity_candidates`: two or more entity ids (all must exist, no duplicates). The call names none of them (for example `ec.generate_private_key(curve)` is ECDSA or ECDH depending on later use), so the scanner reports an ambiguous finding listing every candidate, with the binding's `params` applied to each. Never resolves on its own.
- `params_only: true`: the call names no algorithm (`KeyPairGenerator.initialize(2048)`) and only refines an earlier use. It needs at least one `params` rule and no entity. The scanner applies the parameters to the earlier use of the same receiver type (symbol up to the last dot) in the same function: one candidate gives one refined finding at the refining line; none gives an unknown finding; several different ones give an ambiguous finding.
- `type_arg: "hash" | "key_bits"`: the symbol is written without type arguments (`hkdf::Hkdf::new`) and a call that has them (`Hkdf::<Sha256>::new`, `Hkdf::<sha2::Sha256>::new`) matches it, but only when no binding has the symbol as written, so `pbkdf2::pbkdf2_hmac::<Sha256>` keeps winning. The first type argument, with its path dropped, is read as a stated hash (an entity of type hash or xof) or key size (a sized name, or an entity that fixes one size such as `AES-256`). An argument the knowledge base does not name (a generic `Digest`) states nothing: the finding is still reported, without the hash. Not allowed on a symbol that contains `<`.
- `default_mode`: an entity id of type `mode`, allowed only with `entity_from` using `parse: transformation`. When the argument is a bare block cipher name (`Cipher.getInstance("AES")`) the scanner reports that mode, with a detail saying the code does not state it. A stated mode is never replaced.
- `reference`: optional boolean (`reference: true`); marks a non-call value or type symbol (such as `crypto.SHA256` or `ml_kem::MlKem768`). Requires a fixed `entity`, forbids call-only rules (`match`, `unknown_reason`, `entity_from`, `entity_candidates`, `params_only`, `type_arg`, `allowed_from`, `default_mode`, `any_arg_prefix`, `any_arg_equals`, `any_arg_name`, `params`), and matches `reference` observations emitted only for knowledge-listed symbols.
- `any_arg_prefix`, `any_arg_equals`, `any_arg_name`: optional guards (at most one per binding). `any_arg_name` requires the call to carry an argument with that exact `Name` (such as a shell option paired by `command_options` in `readers.json`). Bindings on the same symbol that match via distinct non-empty guards report independent findings rather than merging into ambiguity.
- `entity_from.rest`: when `true`, reads positional elements from `arg` onwards, or when `name` is set, splits that named string option's value at whitespace and commas into list elements; each element is read on its own (not with `params`, `prefix`, `default`, or `fallback`).
- `parse`: `name transformation oid jose-alg cipher-suite ssh-name protocol curve cng-id openssl-id erlang-atom`. `cng-id` reads a Windows CNG algorithm identifier (`BCRYPT_MD5_ALGORITHM`). `erlang-atom` reads a literal Erlang atom through the scoped `erlang` names and whole-name knowledge lookup; variables remain unknown.
- `entity_from.prefix` is written in front of the value before lookup (only with `parse: name`). `entity_from.default` is the entity when the argument is not passed (the library's documented default). `entity_from.fallback` is the entity when the argument is passed but cannot be read; it must be true whatever the value is, so it names a family and never one variant. None of the three goes with `rest`.
- `params[].as`: `key-bits key-bytes iterations mode padding curve hash salt-bytes nonce-bytes tag-bits protocol-version cost memory-kib parallelism output-bytes`; optional `parse` for name-valued parameters.
  Optional `entity` limits a parameter rule to that resolved primary entity when an API uses the same argument differently for other algorithms.
- Each binding ships at least one positive snippet (`expect` is an entity `id`, or `"unknown"` with `unknown_reason`) and one negative snippet (`expect` is `"none"`).
- `(language, library, symbol)` is unique. Symbol lookup is exact (`BindingsFor`), never a substring.

## Signals (`signals.json`)

Missing-crypto and insecure-configuration patterns. `{"schema_version": 1, "signals": []}` is valid. The file has three lists: `host_classes` (optional), `fixed_forms` (optional) and `signals`.

**Signal.** `id`, `title`, `description`, `kind` (`plaintext-transport plaintext-storage missing-integrity missing-auth missing-validation weak-randomness other`), optional `languages`, `indicators`, `notes`, `candidate` (must be `true`: a signal nominates, it never claims), `sources`, `review_by`. Since stage 10 (additive, `schema_version` stays 1; a signal without the fields below is documentation only and still loads) a signal that the scanner matches also has:

| Field | Meaning |
|---|---|
| `flags` | Finding flags: `missing-crypto` and/or `insecure-config` (at least one), plus `weak` or `deprecated`. |
| `severity` | `info low medium high critical`, separate from confidence. |
| `confidence` | Default confidence of its patterns: `high medium low`. |
| `message` | Must open with `possible missing protection` or `possible insecure configuration` (checked at load). |
| `primitive` | Finding primitive, default `protocol`. |
| `defer_to_algorithm` | Drop the signal on a line where an algorithm finding already reports the same use (the algorithm finding carries the flags). |
| `patterns` | The matching rules, below. |

**Pattern** (one way a signal shows up in one family of languages; the engine knows no API name, everything that names an API is here):

| Field | Meaning |
|---|---|
| `id`, `languages` | Required. `languages` use the binding vocabulary; `config` covers configuration files. |
| `on` | Observation kinds matched: `call`, `config-key`, `literal`, `constant`, `definition`. |
| `no_calls`, `params` | Definitions only (with `symbols`): the body makes no call; the definition has this many parameters. An empty certificate or hostname check is found this way. |
| `symbols` | Exact callee or key names, after import qualification (`javax.net.ssl.SSLContext.getInstance`, also matched under a wildcard import); `*.name` matches any receiver. |
| `keys` | Last segment of the symbol equals one entry (`InsecureSkipVerify` matches `crypto/tls.Config.InsecureSkipVerify`); `fold` makes it ignore case, `_` and `-`. |
| `symbol_regex` | RE2 on the whole symbol, ANDed with `symbols`/`keys`. No selector at all selects every observation of its kinds. |
| `args` | Calls only; every entry must hold. An entry gives `name` (keyword or field), or `index`, or neither (any argument), plus a test. |
| `value` | A test on the value of a config-key, literal or constant. |
| `raw_regex` | RE2 on the source text of the observation. |
| `hint` | `function_regex` / `raw_regex`: the enclosing function name or the source text must match one of them. |
| `requires_import` | The file imports one of these (exact, or a package prefix: `requests` covers `requests.adapters`). |
| `exclude_hosts` | Host class ids; a URL whose host is in one is skipped. |
| `confidence`, `evidence`, `detail` | Override the signal's confidence, the evidence level (default: calls and config keys `called`, literals and constants `mentioned`), the short sentence about what was seen. |

**Test** (in `args` and `value`; every condition present must hold for one candidate string): `equals` (whole string, case-insensitive; an entry `*.NAME` also matches any dotted name ending in `.NAME`), `tokens` (the string split at spaces, commas, semicolons, colons and bars has an equal token), `regex`, `not_regex`, `url_schemes` (the whole string is one URL with no spaces and a real host, e.g. `http`; hosts in `exclude_hosts` are skipped; template holes such as `http://%s/` and `http://${H}/` are not URLs).

`fixed: true` is the one test that stands alone (call arguments only): the argument is **fixed by the source text**, that is a literal, an expression matching a fixed form, a variable that only ever holds those, or a parameter that every caller in the same file passes such a value. The finding says only that the argument is written in the source; **the value is never copied into the output**.

**Fixed form** (`fixed_forms`): `languages`, `regex` (RE2 on the whole expression; a first capture group names a variable that must itself be fixed, as in a conversion or copy of it), `mutable` (the result is storage other code can overwrite: if the variable is handed to another call before the use, it is not fixed), `inline_only` (counts only when written at the use, because a new empty array is usually filled first).

**Host class** (`host_classes`): `id`, `description`, `names` (a host name also covers its subdomains: `example.com` covers `www.example.com`), `cidrs`, `sources`, `review_by`. Shipped: `loopback`, `documentation` (RFC 2606/6761/5737/3849), `invalid`, `xml-namespaces`. The loader resolves `exclude_hosts` ids into the pattern.

Validation at load: wording of `message`, flags, severity, confidence, languages, observation kinds, regexes compile, url schemes, host class ids, a pattern must select or test something, `args` only on calls, a literal or constant pattern needs a `value` or `raw_regex`, host class sources and `review_by`. Unknown fields are rejected as everywhere else.

## Decoded asset claims (`readers.json`)

`asset_claims` supplies rule IDs and detail templates for PEM/DER, keystore,
and construction observations. It contains `rules` and `details` string maps,
`sources`, and `review_by`. The scanner fills template slots only from decoded
identifiers and counts. The key bytes, passwords, and source text never enter
claim assembly. Whole names and OIDs still resolve through entities; these
templates do not assert an algorithm from a PEM label.
Custom knowledge sets that omit `readers.json` use the embedded claim wording;
a supplied `asset_claims` table must include every built-in key.

## Lock file (`LOCK.json`)

```json
{"schema_version": 1, "algorithm": "sha256", "files": {"entities/hash.json": "<hex>", ...}}
```

SHA-256 of every `.json` data file except `LOCK.json`, with CRLF folded to LF, keys sorted. `encrypp-inv knowledge lock --dir data/knowledge` rewrites it (and refuses if the data does not validate). `encrypp-inv knowledge check` fails on a modified, missing or unlocked file. Editing data without re-locking is therefore always visible, and `go test` fails on it (`TestEmbeddedDataMatchesLock`).

## Validation (load time)

Duplicate ids; missing or malformed source, `review_by`, access date or URL; unknown `type`, `quantum`, status tag, ecosystem, role, kind or language; unknown parent or parent cycle; alias, name or OID collision; malformed OID; compositions and replacements referring to unknown entities; replacements to weak entities; unknown JSON fields; stray files; wrong `schema_version`. All problems of a phase are reported together.

`knowledge check` adds: lock verification, a quantum status on every primitive, staleness (`review_by` before today: a warning, or a problem with `--fail-on-stale`) and a count of unverified entities and rules.

## The public subset (`core` channel)

The public repository ships or exports a small, generic subset of the knowledge base (`core` channel) while the full knowledge base is delivered as signed updates (`full` channel). The knowledge schema (`schema_version: 1`) is unchanged.

### Selection rule

"Generic" means the widely documented, textbook primitives and standard-library entry points only:

- **Primitives**: AES (ECB, CBC, CTR, GCM modes), ChaCha20-Poly1305, SHA-2, SHA-3, MD5, SHA-1, HMAC, RSA, ECDSA, Ed25519, ECDH/X25519, DES/3DES/RC4 as the classic weak examples, TLS and SSH basics, PBKDF2, and bcrypt.
- **Bindings**: language standard libraries and the single most common library per language (for example Java JCA, Python `hashlib`/`hmac`/`ssl`, Go `crypto/*`, Node `crypto`, OpenSSL basic calls).
- **Excluded**: long-tail libraries, protocol-operation and receiver bindings, MLS/OpenMLS, post-quantum depth, all non-NIST policy profiles (`bsi`, `eu`, `uk`), and signals beyond three basic ones.

The explicit hand-curated ID list lives in [`tools/bundle/tiers/public.json`](../tools/bundle/tiers/public.json). Target size is roughly 10% by count of entities and bindings; exact counts are printed by `export-public` without padding.

### Exporting

```sh
go run ./tools/bundle export-public --tiers tools/bundle/tiers/public.json --out dist/public-knowledge
```

`export-public` never uses the network. It:

1. Copies only the listed items from `data/knowledge` (or `--data <dir>`).
2. Closes the entity set over required dependencies: parents of kept entities, parts of kept `composed_of` entries, replacement targets (`replaced_by.to`) and their entities for kept `from` entities, and entities referenced by kept bindings, constructions, and parameter specs.
3. Drops any `composed_of` or `replaced_by` entry whose source side is not kept, and drops any policy profile with zero kept rules.
4. Rewrites `LOCK.json` and validates the exported tree with `knowledge.Load` and `knowledge.Check`, failing if anything does not validate.
5. Prints the kept/full counts and percentages per file type.
