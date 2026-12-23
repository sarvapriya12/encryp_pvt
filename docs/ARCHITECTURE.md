# Architecture: where things live

A scan is a pipeline. Each stage is one package that knows nothing about the stages after it.

```
repository on disk
  1. walk        list files, detect language, mark test / vendored / generated code
  2. readers     turn each file into observations: imports, calls, assignments,
                 string literals, config keys (no algorithm names in this code)
  3. resolve     follow values across files: wrapper functions, constants,
                 config values, where a hash or key size really comes from
  4. scan        match observations to the knowledge base, build findings
  5. signals     missing-protection patterns (verification off, plain http, ...)
  6. advise      policy verdicts, replacement, priority
  7. export      text, JSON, SARIF 2.1.0, CycloneDX 1.7 CBOM
```

```mermaid
flowchart LR
  R[Repository on disk] --> W[walk: files, languages, test and vendored tags]
  W --> RD[readers: observations]
  RD --> RS[resolve: follow values across files]
  RS --> M[scan: match against the knowledge base]
  KB[(data/knowledge, signed updates)] --> M
  M --> S[signals: missing protection]
  S --> A[advise: policy, replacement, priority]
  A --> E[export: text, JSON, SARIF, CBOM]
```

## Packages (`internal/core`)

| Package | Job | Change it when |
|---|---|---|
| `walk` | file discovery, language and context tags, ignore rules | a file kind is missed or mislabeled |
| `lang` | static facts per language (extensions, import rules) | adding a language |
| `readers/*` | one reader per language family; `registry` is the one table that names them | the code of a language is read wrongly |
| `observe` | the observation record every reader emits | never, unless every reader changes |
| `resolve` | cross-file values and wrapper summaries | a value is not followed across a call or file |
| `knowledge` | loads and validates the data under `data/knowledge`; resolves names | a data rule needs a new field |
| `scan` | the matcher (`match*.go`), the index of bindings, the pipeline, triage | a finding is built wrongly |
| `signals` | missing-crypto and insecure-config patterns | a new misuse pattern |
| `constructs` | hand-written cryptography found by constants and shape | detecting home-made algorithms |
| `advise` | policy verdicts and replacements | policy output changes |
| `finding` | the finding record (schema v1) | never lightly: it is the contract |
| `export` | output formats | a format changes |
| `suppress` | inline, file and baseline suppressions | suppression rules |
| `verify` | optional hand-off to the proof engine | proof integration |
| `score` | benchmark scoring with confidence intervals | measuring the scanner |
| `config` | the project's `.encryp.yml` | user-declared wrappers |

`internal/gitscan` checks a GitHub repository link and clones it with the external `git` program into a
folder of its own (`<app data>/clones/<random>`), for the app's "GitHub link" scan; `internal/tui` calls it
and then scans the copy with the same engine and deletes it. It uses no network package.

`internal/selfupdate` is how the installed app replaces itself: `release.json` (format and checks, `release.go`), the archive and the swap by rename (`apply.go`), and the orchestration (`updater.go`). It holds no network code: files are fetched and signatures opened through `internal/datasync` (`OpenDocument`, `Fetcher.Document`, `Fetcher.File`), which any new kind of signed file can use. The format is read tolerantly and may grow (see `docs/DISTRIBUTION.md`, "How the app update may grow"). `internal/notify` shows a desktop notification; `internal/tui` decides when (a scan ended, the option is on, and the app's window is not in front: Windows asks the system, other terminals report focus themselves). `internal/tui` draws the app. Its colours and screens follow the design in `docs/design/` (see the table there); `internal/tui/cat` is the typing cat shown while a scan runs, a port of the approved asset that the tests compare with the original byte for byte.

`internal/commands` is the command line (flags, output, exit codes) and holds no scanning logic.
`internal/utils` is files, terminal and logging. `internal/datasync` and `internal/feedback` are the
only packages allowed to use the network, and nothing in the scan path calls them.

## The matcher (`internal/core/scan`)

| File | Contents |
|---|---|
| `match.go` | the engine, the per-file context, entry points |
| `match_receivers.go` | which type a variable holds, so `obj.method()` finds its binding |
| `match_eval.go` | evaluating one observation, list arguments, merging outcomes |
| `match_binding.go` | applying one binding: entity, stated facts, type arguments, parameters |
| `match_refine.go` | whole-file passes: modes, refining calls, restated parameters |
| `match_emit.go` | turning outcomes into findings, de-duplication |
| `index.go` | the lookup from a symbol to its bindings |
| `pipeline.go`, `run.go` | the stages above, run over all files with workers |

## Knowledge is data, not code

Everything that names an algorithm, library, protocol or policy is JSON under `data/knowledge`:
`entities/`, `bindings/`, `namespaces.json`, `signals.json`, `policies/`, `paramspecs.json`,
`readers.json`, `constructions.json`. `LOCK.json` pins their hashes; `encrypp-inv knowledge check`
verifies them and `knowledge lock` refreshes the pin after a reviewed change. The field-by-field
description is `docs/KNOWLEDGE_SCHEMA.md`.

Two tests keep it that way. `tests/rules/hardcoding_test.go` counts crypto names, language
branches and magic limits in code against an allow-list. `tests/rules/layers_test.go` lists which packages may not
import which, so a stage cannot reach into a later one. A change that adds a name to code instead of data fails them.

## Where to make a common change

- A library call is not recognised: add a binding in `data/knowledge/bindings/<language>.json`.
- A whole library should at least produce a lead: add its prefix to `namespaces.json`.
- A call has type arguments (`Hkdf::<Sha256>::new`): write the binding without them and set `type_arg`.
- A new misuse pattern: add a signal in `signals.json`.
- A language is read wrongly: fix its reader under `readers/<language>`.

The lexical reader takes optional call syntax from `lang/table.go`: callee
separators, constructor words, bracketed static calls, prefix calls, and import
statement forms. Rows that reuse another language's binding vocabulary can
require a matching import before assigning the reused binding vocabulary. The
reader keeps its earlier dotted-call observations, normalises supported new
callees to dotted spelling, and retains low confidence. It does not infer
receiver types or arguments it cannot read.

For languages with module-atom calls, the lexical call syntax declares the
qualifier punctuation, atom argument form, and same-file module declaration.
Those rows read only atom-qualified calls. A numeric first element of a tuple
can supply a parameter such as a key size; other expressions stay unknown.
