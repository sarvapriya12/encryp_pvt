# Stage 02 decisions

Each entry: what was decided, why, what was rejected. The parser decision itself
is in `docs/decisions/0001-parser.md`; this file records the smaller choices
made while building the spikes and the model.

## Spike method

1. **One shared extractor for spikes A and B.** `extract.go` sees only a small
   `Node` interface and is copied byte-for-byte into both spikes. Reason: any
   difference in output is then caused by the parser, not by extraction code.
   Rejected: separate extractors per binding (differences would be
   unattributable).
2. **A real-world stress set in addition to the 107 corpus lines.** The corpus
   has about 380 lines of fixtures, too small to show whether a young parser
   breaks on messy code. The set is about 4,500 files (about 25 MB) of real
   cryptographic code: jjwt and Bouncy Castle (Java), musl libc and
   crypto-algorithms (C), Crypto++ (C++), crypto-js and node-forge (JS), jose
   (TS), RustCrypto and ring (Rust), jwt-dotnet and Bouncy Castle C# (C#). They are
   read as text only, pinned by module version in `spikes/realworld/fetch.sh`,
   and not stored in the project. Rejected: only the corpus (too easy), cloning
   repositories with git (the Go module proxy gives pinned, checksummed
   snapshots without running anything).
3. **The tree-sitter C runtime is the reference for A, not hand-labelled ground
   truth.** There are no labels for 4,500 real files. Spike B (C runtime) and
   spike A (pure Go) are compared observation by observation; spike C is compared
   against A. Disagreements are sampled and explained in the decision record.
   This shows A reproduces the reference implementation, not that either is
   perfect. The corpus (labelled) and the trap fixtures (labelled) give the
   absolute numbers.
4. **Corpus scoring measures reader-level responsibility only** (does an
   observation exist on the labelled line and overlap the matched text, is the
   enclosing function right, are string literals reported, are comment-only
   lines silent), not detection. Tier 1 counts calls and literals; tier 2 also
   counts identifier references, because cases such as `return RSA_PKCS1_PADDING`
   or `CryptoPP::GCM<CryptoPP::AES>::Encryption gcm;` contain no call and no
   literal. Both tiers are reported; neither was tuned to the corpus.
5. **Bug found in my own extractor, fixed, and recorded.** The TypeScript type
   keyword `string` has the same node kind as a string literal in the JS/TS
   grammars (an anonymous token); the first run counted it as a literal in both
   A and B. Fix: only named nodes count as literals. Likewise the shorthand
   destructuring identifier kind was missing. Both fixes are generic, not
   corpus-specific.
6. **Benchmarks use whole-process wall time plus peak working set** (bench.ps1,
   3 runs, min and median), and separate parse and extraction times inside each
   run. The machine was shared with other builds, so numbers are indicative; the
   ordering A faster than B, C fastest, was stable.
7. **A second cgo binding (smacker) was added to B** after the official binding
   turned out slower than the pure-Go parser. Without it, "cgo is slow" and "the
   official Go binding is slow" could not be told apart.

## Spike C scope

8. Spike C was given real effort (about 1,100 lines) but no per-corpus tuning:
   tuning stopped when each remaining gap was a structural limit of lexical
   parsing (declaration versus call without a type system, macros, interpolation
   holes), not a bug. Improvements made after the first real-world run are all
   language-general (JS `${}` substitutions, TS overload signatures, Rust
   attributes and `pub(...)`, C line-continued comments, C# expression-bodied
   members).

## Observation model

9. **Fields beyond the plan's list, each justified by a stage-05/06 need:**
   `Arg.LitType` (a string "1024" and a number 1024 differ for key sizes),
   `Arg.Name` (keyword arguments), `Arg.Resolved` and `Arg.Provenance` (stage 05
   asks for constants resolved "with provenance"), `Observation.Value` (a
   literal or constant needs somewhere to put its value; the plan only had Raw,
   which is source text and gets clipped). Rejected: overloading `Raw` for
   values (it is display text and may be clipped), and a free-form
   `map[string]any` (untyped, not validatable).
10. **`File` is defined in `observe`** (`Path`, `Lang`, `Content`) so a reader can
    be written and tested without the walker. The walker's own file type can be
    adapted in one line.
11. **Canonical order is part of the contract** (`Less`/`Sort`, enforced by
    `Checked`), so scan output is deterministic regardless of reader internals.
12. **`Validate` is strict about paths** (repo-relative, forward slashes, clean)
    and UTF-8, because the walker and report rules require both and a reader is
    the first place they can break.
13. **The "no algorithm knowledge" rule has a tripwire test**
    (`observe_rules_test.go`): identifiers and string literals in the `observe`
    package may not contain algorithm words; comments are exempt. It currently
    covers only `internal/core/observe`. Extending it to `internal/core/readers`
    is a one-line change for the orchestrator once those packages exist; it was
    not added now because it would make this stage's tests fail on another
    stage's files.
14. **`Readers` (a map by language) instead of a global registry.** No package
    state, no init order, trivial to construct in tests.

## What was not done

15. The main `go.mod` was not edited (not owned). Adopting gotreesitter means
    one `go get github.com/odvcencio/gotreesitter@v0.59.0` in the main module,
    done by the orchestrator, plus the build tags in the decision record.
