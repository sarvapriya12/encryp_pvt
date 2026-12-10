# Stage 02 open questions

## Needs the user

1. **Accept a third-party dependency in the main module.** The recommendation
   (gotreesitter, MIT, pure Go, `CGO_ENABLED=0`) adds one module to `go.mod`.
   CLAUDE.md says "minimal dependencies"; this is the one place a parser is
   worth it. Needs a yes before the orchestrator runs `go get`. No cgo is
   required, so the "single static binary, no toolchain" promise holds.
2. **Maintenance-risk tolerance.** gotreesitter was created 2026-02-20, has
   one dominant author (5,174 commits; the next four contributors have 9 to 14
   each, per the GitHub contributors API on 2026-12-09), 115 tags, and a README claiming 206 grammars certified against the C runtime.
   The measured results below agree with that claim for 6 of 7 languages. If
   the author stops, the code is MIT and pure Go and can be vendored with the
   eight grammar blobs it needs (about 1.3 MB). The user should confirm that
   this exit route is acceptable.
3. **Only if the pure-Go option ever stops being enough:** cgo via the official
   binding works on Windows with `zig cc` (measured) but changes the product
   promise (C toolchain to build, no `go install` for users without a compiler,
   macOS cross-build failed from this machine). It was NOT adopted.

## Unverified in this stage (facts and checks left open)

4. **Linux and macOS runs.** Only Windows ran the spikes. Linux/amd64 and
   darwin/arm64 builds with `CGO_ENABLED=0` succeed (file type checked) but were
   not executed; stage 14 CI must run the corpus and real-world checks on both.
5. **Grammar revisions differ between A and B.** gotreesitter pins its own
   grammar commits (see `licenses/grammars.json` in the module); B used the
   latest released grammar modules. Most differences are therefore not parser
   differences. The C++ gap (582 observations in A only, 113 in B only, of about
   220,000) and two TypeScript `import(...)` type positions are the visible
   effects. Not investigated further.
6. **Python and Go were not measured.** The plan lists seven languages; Go uses
   `go/parser`; Python is in the stage-05 plan. gotreesitter ships a Python
   grammar (MIT) but no Python extraction or timing was done here.
7. **Rust macro arguments.** Both tree-based spikes return macro arguments
   (`println!("{}", f(1))`, `vec![...]`) as an unparsed token tree, so calls
   inside macros are missing (trap fixture `real_3`). Spike C finds them. The
   stage-09 Rust reader must re-parse token trees or fall back to the
   tokenizer there.
8. **Memory on very large files.** Spike A used about 460-650 MB (heap/sys) on
   6 MB hostile inputs (single 1.5 MB line, 200,000-element table); the C
   runtime used about 90-140 MB. The scanner should keep the size cap
   (`utils.ReadCapped`) and decide whether a per-file token or node budget is
   needed. No limit was tuned here.
9. **Idle grammar load cost.** First use of each grammar costs about 15 to
   20 ms in A (measured as 130 ms for the first parse of 7 grammars). A scan
   of a repo with two languages pays about 40 ms once; not a concern, but note
   it for the `--no-index` or one-file use case.
10. **Timings are from a shared machine** and single-OS. Treat ratios as
    indicative; the decision does not depend on small differences.
11. **gotreesitter licence of 3 GPL-3.0 and 1 MPL-2.0 grammars** (caddy,
    disassembly, jq, nim) is avoided by the `gotreesitter_no_copyleft` tag and
    by the per-language subset tags; verified that a build with the eight
    subset tags registers exactly eight languages. The MIT notices of the eight
    grammars and of gotreesitter itself must ship with the binary (stage 14:
    THIRD_PARTY_NOTICES).
