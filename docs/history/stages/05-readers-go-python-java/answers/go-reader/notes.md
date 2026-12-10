# Go reader notes (stage 05, step 1)

Code: `internal/core/readers/golang/` (reader.go, walk.go, eval.go, names.go). Tests: `tests/core/readers_go_test.go`, `tests/core/readers_go_fuzz_test.go`. Standard library only (go/parser, go/ast, go/constant, go/scanner).

## Observation conventions
- import: Symbol = path, Value = alias ("." dot import, "_" blank, "" none).
- call: Symbol qualified with the import path when the selector root is an imported, unshadowed package (`crypto/md5.Sum`); otherwise as written (`b.Encrypt`, `g`, `[]byte`, `func literal`). Chains keep the call: `crypto/sha256.New().Write`.
- composite literal of a named type: call observation, Symbol = qualified type, Args named by field; plus one config-key per keyed field at the field's own line, Symbol `<type>.<Field>`. Elided element types take the type of the enclosing slice/array/map literal. []byte{...}, map[...]{...} are not reported as calls; their string elements are literal observations.
- `x.F = v` assignment: config-key, Symbol = selector (qualified if rooted at an import), Value = folded value or source text.
- constant: package-level and local `const`, iota groups with implicit repetition; Value = folded value, Raw = declaration.
- literal: string literals that are not call args, const values, struct tags or import paths; empty strings skipped.
- Function: `Name`, `Type.Method`; function literal in a package-level `var x = func(){}` is `x`; other literals use the surrounding function.
- Args: literal (string, number incl. -1 and char literals, bool, nil as null), identifier (as written, dotted), expression (clipped source). Constant-foldable identifiers/expressions get Resolved + Provenance (`const NAME at file:line`, or "constant expression of literals"). Folding uses go/constant: + - * / % shifts bit ops comparisons, string concat, len("..."), numeric/string conversions. Caps: 4096 bytes, 4096 bits, shift <= 4096, 20000 steps; cycles and over-cap values stay unresolved.

## Limits and known gaps
- Import local name for an unaliased import is the last path element minus major version (convention). A package whose declared name differs is not resolved (symbol stays as written).
- Dot-imported names are not resolved (cannot be told from same-package names in other files).
- Identifier arguments are "as written" (`tls.VersionTLS10`), not qualified; a later stage must resolve them with the file's import observations. observe has no field for this.
- Method calls on local values (`b.Encrypt`) are not type-resolved; the aes.NewCipher call sits in the same Function, correlation is for stage 06.
- Constants from other files/packages, typed wraparound, non-constant vars are unresolved. Empty-string consts cannot carry Resolved (empty means "nothing folded").
- Uses ast.Object resolution (deprecated in go/ast but present) for shadowing and const lookup.
- Syntax errors: partial observations with nil error; `Reader.ReadDetailed` also returns SyntaxErrors/FirstError. A file without a package clause is retried with a synthetic `package _;` (offsets mapped back, lines unchanged).
- Lone-CR line endings: Go's scanner does not see them as newlines, so such a file parses as one line (as the Go compiler would).
