# Findings schema (v1) and scoring rules

Schema id: `encryp-inv/findings/v1`. The Go types are in `internal/core/finding`; the scorer is in `internal/core/score`. This file is the contract: every scanner stage emits it, every consumer (scoring, advisor, exports) reads it. Our own schema is the source of truth; SARIF, CycloneDX CBOM and other formats are exports.

New scans write v1. The decoder also accepts v0 for historical score fixtures and reports; unknown fields are still refused.

## Document

```json
{
  "schema": "encryp-inv/findings/v1",
  "findings": [ { "...": "..." } ],
  "leads": [ { "file": "app.py", "line": 1, "detail": "..." } ],
  "coverage_files": [ { "file": "app.py", "language": "python", "kind": "source", "status": "read", "observations": 4 } ],
  "coverage_gaps": [ { "file": "helper.kt", "language": "kotlin", "reason": "lexical-calls-only" } ]
}
```

- UTF-8 JSON (a leading BOM is tolerated). Unknown fields are refused, so a misspelt field is an error and never silently dropped.
- Findings are written in canonical order: `file`, `line`, `col`, `rule`, then `algorithm`, `mode`, `key_bits`, `curve`, `hash`, `padding`, `function`, `role`, `status`, `detail`, `id`. The order is total, so equal input gives byte-equal output. No timestamps and no absolute paths appear in the document.
- `file` is **repo-relative with forward slashes** (CLI rule 7): a clean path, no leading `/`, no drive letter, no backslash, no `./`, no `..`. A finding that breaks this is an invalid file (exit 2), not a silent mismatch.
- `leads` records imports of known crypto libraries without a classified operation. They are not findings or evidence that an algorithm ran.
- `coverage_gaps` records each skipped, unreadable, oversized, unclassified, unsupported or partially parsed file. A gap means that file has not been fully inventoried.
- `coverage_files` records every file the walker saw, including its kind and valid/invalid observation counts. `read` means a reader completed and all returned observations passed validation; it does **not** certify that the reader recognized every operation. `partial` means the reader rejected observations or explicitly supports only part of the file. Browser templates, Svelte, Vue and HTML readers inspect script elements but not template expressions or inline handlers (`embedded-script-only`); source languages without a dedicated parser inspect qualified calls conservatively (`lexical-calls-only`); HCL reads simple block headers and assignments but leaves nested expressions unresolved (`hcl-structure-limited`); templated source retains a `template-syntax-only` gap. `skipped` means no reader result was used. The `partial` and `skipped` subset equals `coverage_gaps`; the document validator checks this invariant.

## Finding

Zero values mean "not stated" and are left out of the JSON. Field order below is the JSON field order.

| Field | Type | Meaning |
|---|---|---|
| `id` | string | `F0001`, `F0002`, ... by position in canonical order. Only stable within one run. Assigned by `finding.Finalize`. |
| `rule` | string, required | The rule that produced the finding, for example `py.hashlib.md5`. Rule id, severity and confidence are separate fields. |
| `kind` | `crypto-operation` or `security-control` | A security control may have no named algorithm. |
| `triage` | `review` or `background` | Text shows both by default; `--view` filters text only. |
| `triage_reason` | string | Machine-readable explanation. `security-purpose-function` is a name hint, not proof of value flow. |
| `purpose` | `unknown` | Set when the code does not show what a hash or random value is used for. The algorithm can still be `resolved`. |
| `severity_reason` | string | Explanation of a non-informational rank. |
| `severity` | `info` `low` `medium` `high` `critical` | Impact judgement. Policy, not fact; filled by the advisor. Separate from confidence. |
| `file` | string, required | Repo-relative path, see above. |
| `line` | int, required | 1-based line of the use. |
| `col` | int | 1-based column; 0 or absent when not known. |
| `function` | string | Enclosing function or method name. |
| `algorithm` | string | The algorithm family name as the scanner resolved it (`AES`, `SHA-256`, `RSA`). Mode, size and curve are not part of it: report `AES` with `mode: "GCM"`, `key_bits: 256`. |
| `mode` | string | Block-cipher mode (`ECB`, `GCM`, ...). |
| `key_bits` | int | Key or modulus size in bits, only when it is known from a literal. |
| `iterations` | int | Work factor of a password-based derivation, only when it is known from a literal or a folded constant. |
| `curve` | string | Elliptic curve name. |
| `hash` | string | Hash used inside the construction (RSA-PSS with SHA-256, HMAC, ECDSA). |
| `padding` | string | Padding scheme. |
| `primitive` | string | Kind of primitive: `hash`, `block-cipher`, `ae`, `pke`, `signature`, `kem`, `kdf`, `drbg`, `protocol`, `library`, ... (the vocabulary of the test corpus). |
| `role` | string | Usage role used for replacement advice: `encrypt`, `decrypt`, `sign`, `key-agree`, `hash`, `mac`, `kdf`, `rng`. Not validated here; the knowledge base owns the role list. |
| `evidence` | `mentioned` `called` `implemented` `verified` | Evidence level, weakest first. Only the proof engine may ever justify `verified`. A name, import, API call or constant only nominates. |
| `flags` | list of strings | Any of `weak`, `deprecated`, `quantum-vulnerable`, `grover-reduced`, `pq-safe`, `hybrid-pq`, `missing-crypto`, `insecure-config`, `possible-quantum-vulnerable`, `possible-weak` (an allowlist permits such an algorithm; which one runs is not known; gates `--fail-on` like the flag without `possible-`). |
| `context` | `security` `non-security` `test` `vendored` | Where the finding sits. |
| `status` | `resolved` `ambiguous` `unknown`, required | How far the observation was resolved. Never guess, never silently drop. |
| `trace` | list of `{file, line, kind, symbol}` | A bounded supporting path from a source location toward the operation. It contains no literal values or source code. It may include assignments, constants, config values, wrapper calls and a crypto call. Direct matches have one call anchor. |
| `trace_status` | `anchor-only` `supporting` `representative` `truncated` | Describes the path evidence, not whole-program completeness. `representative` retains one path when alternatives were merged; `truncated` means the 32-step cap was reached. |
| `allowed_algorithms` | list of entity IDs | Algorithms permitted by a literal protocol allowlist. These are possibilities, not the selected runtime algorithm. |
| `candidates` | list of `{algorithm, mode, key_bits, curve, hash, reason}` | Required (at least two, each with an algorithm) when `status` is `ambiguous`; not allowed otherwise. |
| `detail` | string | For `unknown` and `ambiguous`: the expression or reason that could not be resolved. |
| `confidence` | `high` `medium` `low` | How sure the scanner is of the identification. Categorical on purpose: a number such as 0.83 would suggest a calibration the tool does not have. |
| `fingerprint` | string | `fp0-` plus 32 hex digits, see below. |
| `replacement` | `{to: [..], profile, note}` | Advice (policy). Filled by the advisor; ignored by scoring. |
| `suppressed` | `{kind, reason, source}` | Present when the user suppressed the finding (stage 08, additive; the schema string does not change). `kind` is `inline` (an `encrypp-inv:ignore <rule> -- reason` comment), `ignore-file` (a line of `.encrypinv-suppressions`) or `baseline` (the fingerprint is in the baseline file); `reason` is required; `source` is where it is written (`path:line`, or the baseline file name). A suppressed finding stays in the document and stays visible; it is only left out of the `--fail-on` counts, and SARIF will map it to `suppressions`. Scoring ignores the field. |

Status rules (checked on load):

- `resolved` must name an `algorithm`. A `security-control` or signal may omit it. A resolved finding has no `candidates`.
- `ambiguous` lists at least two candidates, each with an algorithm.
- `unknown` names no algorithm and lists no candidates. Put the unresolved expression in `detail`.
- Trace paths are supporting evidence, not proof that every feasible execution path was followed. A missing reader, dynamic choice or depth limit remains a coverage gap or an `unknown` finding.

## Severity and triage policy

The policy date (`--as-of`) determines which dated rules are in force. Severity is assigned after resolution and triage; a primitive flag alone is insufficient for a high rank.

| Evidence and use | Rank |
|---|---|
| Test, vendored, mention-only or background inventory | info |
| Unknown or conflicting algorithm, or low-confidence identification | info |
| Supported unsafe security use, called or implemented | high |
| In-force deprecation or classical key establishment exposed to quantum risk | medium |
| Effective unsafe configuration | medium |
| Optional unsafe setting, classical signature inventory, or missing-protection candidate | low |
| Normal cryptographic operation or incidental random number | info |

These bands are review priorities, not claims of exploitability. SHA-256's `grover-reduced` flag alone does not mean it is broken by a quantum computer.

## Fingerprint

`fingerprint = "fp0-" + hex(first 16 bytes of SHA-256(baseKey || 0x1e || ordinal))`.

`baseKey` is `rule`, `file`, `function`, `algorithm`, `mode`, `key_bits`, `curve`, `hash`, `padding`, `role` and `status`, joined by a separator byte. The `ordinal` is the finding's order of appearance among findings with an identical base key (two AES-ECB calls in one function get 0 and 1).

It does not depend on `line`, `col`, `id`, `severity`, `confidence`, `evidence`, `flags`, `context` or `replacement`, so editing code above a finding, or changing a judgement, keeps its identity. Renaming the file or the function, or changing what the finding says, changes it. This is a suppression key, not a security feature.

## Scoring (`encrypp-inv score`)

```
encrypp-inv score --truth <test_repos dir> --findings <file.json|-> [--json] [--lenient] [--details] [--bootstrap N] [--seed N]
```

The truth directory holds one directory per language or file kind with a `ground_truth.jsonl` (label schema in `test_repos/README.md`). A directory without that file (such as `tools/`) is skipped. **Finding paths are relative to the truth directory**, so a finding for `python/app/aes_modes.py` is scored against the label file `app/aes_modes.py` in `python/`. Scanning the whole corpus directory produces exactly these paths.

### Loading the labels

Refused with an error (exit 2): an unknown `label` (only `TP`, `TN`, `UNK`), `category`, `context`, flag or `expected.evidence`; an unknown JSON field; a `language` that differs from its directory; a bad path or line; a duplicate `id`; a `twin_of` that does not exist; a `UNK` case that is `resolvable: true`; a `TN` case with a non-empty `expected`.

A `TP` case with `resolvable: false` is treated like `UNK` (the right answer is "unknown").

### Matching

Strict mode (line tolerance 0) is the headline number. `--lenient` uses tolerance 3 and the report says it is not the headline.

Findings are first put in canonical order. Cases are in order of path, line, id. Then, in this fixed order of phases, free findings are paired with free cases in the same file whose line is within the tolerance, nearest line first, ties broken by finding order then case order. Each finding and each case is used at most once.

1. A **resolved** finding whose algorithm family equals the label's family, on a `TP` case: **true positive**. If the label states no algorithm (a signal), any resolved finding at the place matches.
2. An **ambiguous** finding that lists the right family among its candidates, on a `TP` case: outcome `ambiguous`. It is not a true positive (the tool did not commit), it is a false negative, and it is not a false positive. It is reported separately.
3. An **unknown** finding on an `UNK` case: **correct abstention**.
4. An ambiguous finding on an `UNK` case: outcome `ambiguous` (candidates, not a guess, not the expected answer).
5. A resolved finding on an `UNK` case: a **guess**, a false positive.
6. An unknown finding on a `TP` case: the tool abstained where it could have answered. A false negative, not a false positive.

Every finding still unmatched is a **false positive**, attributed to the nearest label in the same file within tolerance (a free label before a taken one on a tie), or to `(unlabelled)` if there is none. Reasons: `on-tn-line` (a finding of any status on a `TN` line, a false positive in that case's category), `on-unk-line`, `guessed-unk`, `wrong-answer` (for example SHA-512/256 reported as SHA-256), `duplicate` (a second finding on an already matched label), `unlabelled`. An unknown finding that matches no label is a false positive too.

A `TP` case with no match ends as `matched`, `ambiguous`, `abstained`, `wrong` (something else was reported there) or `missed` (nothing was). An `UNK` case ends as `abstained` (correct), `ambiguous`, `guessed` or `missed`: silence on an `UNK` case is not an answer.

Findings in corpus metadata files (`<dir>/cases.json`, `<dir>/ground_truth.jsonl`) or outside every corpus directory are **ignored and counted** in the report. If no finding at all falls under a corpus directory, the run is an error (the paths are probably relative to the wrong root).

### Algorithm family

The family comparison is injected (`score.FamilyResolver`). The default, `KBResolver`, maps a name that resolves in the knowledge base to its canonical entity id and compares ids, so `SHA-256` and `SHA2-256` agree and `SHA-512/256` does not equal `SHA-256`. A name that does not resolve is compared as a whole normalised name (`knowledge.Normalize`). Names are never searched inside longer strings, and an entity is not merged with its parent, so a finding that says `AES-128` is not the family `AES` unless the knowledge base lists it as an alias: report `AES` plus `key_bits`.

### Metrics

- **TP / FP / FN**: as above. Micro precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN). A metric whose denominator is 0 is **undefined** (`null` in JSON, `n/a` in text), never 0 or 1; with this definition an empty findings file has recall 0, F1 0 and precision undefined.
- **Groups**: per language (directory), per category and per primitive (the label's `expected.primitive`; `(none)` for labels without one). A false positive counts in the group of the label it is attributed to; unlabelled ones form `(unlabelled)`.
- **Macro** averages: the mean of the per-language (and per-category) precision, recall and F1 over the groups where that metric is defined.
- **Field accuracy** among matched findings: `mode`, `key_bits`, `curve`, `hash` (family comparison), `padding`, `primitive`, `evidence`, `context`, `flags`. Only fields the label states are scored (denominator = matched cases whose label states the field); a missing field in the finding counts as wrong. Strings compare case-insensitively. `flags` is exact set equality; flag-level precision and recall are reported beside it.
- **Coverage**: of the answerable (`TP`) cases, the share that received a resolved answer (right or wrong) = `resolved_answers / answerable_cases`; **recall on resolved** = matched / resolved answers.
- **True negatives**: false-positive rate = TN cases with at least one finding / TN cases (and the number of such findings).
- **Unknown cases**: counts of abstained, ambiguous, guessed and silent, and the correct-abstention rate.
- **Bootstrap** (optional, `--bootstrap N`): 95 percent percentile intervals for micro precision, recall and F1 from N resamples (with replacement) of the scoring units (one per label, plus one per unlabelled false positive) using a seeded generator (`--seed`, default 1). Resamples where a metric is undefined are left out of it.

### Output and exit codes

Text table by default, `--json` for the full report (`encryp-inv/score/v0`; it lists the missed cases and false positives). `--details` adds those lists to the text. The report has no timestamps and no filesystem paths, so equal inputs give equal bytes. The exit code is **0 whatever the scores are** (it is a report); invalid input (bad flags, unreadable or invalid truth or findings, a findings file that does not fit the corpus) is exit 2.
