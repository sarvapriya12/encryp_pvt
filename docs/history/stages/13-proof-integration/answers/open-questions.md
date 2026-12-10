# Stage 13 open questions

Needs the user or another stage:

1. **Findings schema**: add the `proof` object (see report.md) or keep `Detail`? Until decided, the evidence id and scope are only in a free-text line.
2. **Who wires `scan`?** `--evidence-dir`, `--verify-with` and the `ProveHint` line in reports still have to be added to `internal/commands/scan.go` and `internal/core/scan` once that stage is finished. Design in `docs/PROOF_INTEGRATION.md`, "Integration design". The scan must pass `Options.SameAlgorithm` backed by the knowledge base for production use; the default fold is deliberately narrow.
3. **Trust model for `--evidence-dir`**: is "the directory owner is trusted" acceptable for v1, or should `--evidence-digests` (a user-held list) be required for any `verified`? Evidence is unsigned today; asking the proof engine to sign its evidence (or to include a digest of the contract registry) would close this and is a change in the other project.
4. **Proof engine schema changes**: who tells this project when `schema_version` moves past `0.6`? Today a new version is rejected with a reason, which is safe but silent for the user unless the rejects are printed.

Unconfirmed (`verify`):

- The proof engine was never run here; everything about its behaviour comes from reading its source and its 64 existing evidence files. `encryp prove` exit-code behaviour (0 even when inconclusive; 2 on error) is from `cmd/encryp/main.go` and `math.go`, not from an execution. The external runner requires exit 0 and valid evidence, so a different convention would only make it stricter.
- Whether the engine's Go front end can run cgo or other build tooling on a scanned repository: reasoned from `go/packages` use, not tested. The flag help must warn.
- A Go proof is recorded for one `GOOS`/`GOARCH`/tag set; the scanned file may be compiled differently. The build context is shown, not enforced.
- Linux/macOS: the test builds a fake engine with `go build`; only run on Windows here. `-race` not run (CLAUDE.md).
- A Go method symbol in evidence (`(*T).M`) versus what the Go reader reports as `function` for a method: normalised for comparison, but the reader's actual output for methods was not checked.
- `target.dir` for the llvm-ir evidence refers to the `.ll` file; no mapping from `.ll` back to a `.c` exists, by design.
