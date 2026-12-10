# Java reader: open questions and observe gaps

For the user / orchestrator:

1. **Build tag for the parser.** The default build reads Java with the in-package tokenizer; the tree-sitter path needs `-tags gotreesitter_no_copyleft` (reason in `decisions.md` section 1). The release build, `bin/` wrappers and CI must pass the tag, and CI should run the Java tests in both modes. If the user prefers the parser in the default build, the only clean way is to vendor or fork `grammars/runtime` without the copyleft scanners.
2. **go.mod.** `github.com/odvcencio/gotreesitter v0.59.0` is marked `// indirect`; it is now imported directly (behind the tag). `go mod tidy` will drop the `// indirect` comment. Not done here (go.mod is not owned by this stage).

Observe model gaps found:

- No flag for "partial result". The reader exposes `java.Reader.ReadResult` (`Partial`, `ErrorNodes`, `Tokenizer`, `Reason`, `Skipped`); `observe.Reader` has no way to carry it.
- No lambda (or other non-call construct) kind. `(hostname, session) -> true` is represented as a `literal` observation with Value `true` and Raw = the lambda text; later stages may want a dedicated kind.
- `Arg` has no line, so a literal argument on a different line from its call cannot be located by line.
- An empty `Resolved` means "nothing folded", so a constant that folds to the empty string cannot be expressed.
- No field for "unresolved package prefix candidates" (wildcard imports). Wildcard-imported names stay as written; the file's import observations carry `pkg.*`.
- The `literal` doc mentions only string and number; this reader also emits bool/null literals for lambda results.
