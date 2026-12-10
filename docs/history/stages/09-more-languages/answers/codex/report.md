# Stage 09 reader report after feedback

Built independent C, C++, JavaScript, TypeScript, Rust, and C# readers with a shared byte lexer/call helper in internal/core/readers/cfamily. Config, manifest, and PEM readers remain separate. Source observations are syntax facts: imports, calls, foldable constants, and actual object/property configuration. Identifiers and prose are not emitted as literals. The scanner, binding data, score fixtures, and corpus were not edited.

Strict corpus evidence requires a call/config-key/PEM observation at the labelled line whose last symbol segment or argument/value matches the case text at a token boundary. Manifest dependency observations are accepted for manifest cases because that format has its own KindDependency. Empty match text never passes. Every observed line is checked against the file and every kind/line/column/symbol tuple must be unique. Comment/prose TNs reject call/config/literal evidence. A non-security dependency TN may still produce a dependency observation.

| Reader | Strict TP/UNK | TN |
|---|---:|---:|
| C | 14/16 | 2/2 |
| C++ | 7/7 | 2/2 |
| JavaScript | 16/16 | 2/2 |
| TypeScript | 6/7 | 2/2 |
| Rust | 10/13 | 2/2 |
| C# | 16/16 | 2/2 |
| Config | 16/16 | 3/3 |
| Manifest | 15/15 | 5/5 |
| PEM | 7/7 | 1/1 |

Unmet strict IDs: C c-rsa-pkcs1 (macro reference in a return) and c-handwritten-chacha (function definition); TypeScript ts-ml-kem (destructured dynamic import, then a returned identifier); Rust rs-ring-gcm, rs-rsa-pkcs1, and rs-ml-kem (constant/type references). These lines have no call, config assignment, or PEM block. Creating one would misrepresent the syntax. Their imports/constants may still be observed where appropriate. The strict corpus tests intentionally fail for these six cases.

Exact idiom tests cover each source language, including import aliases, chained calls, constructors, constant folding, disabled C code, Rust macro arguments, C# interpolation, TS type-only imports and overloads, and the absence of identifier literals. Config idioms cover nginx, sshd lists, properties, and nested YAML. Manifest idioms cover all six formats. PEM tests check RSA, ECDSA, Ed25519, certificate OIDs/validity, and empty/invalid input. The algorithm-word tripwire is applied to source/config/manifest readers.

All nine fuzz targets passed 15 seconds each with line-range and duplicate invariants. Vet and the no-cgo build pass. The exact full test gate fails on the six strict labels and on missing score fixtures outside Stage 09 ownership. The exact formatting gate lists one generated Go file under .gotmp; all owned Go files are formatted. Details are in verification.md.

The readers use the standard-library tokenizer route. They do not infer crypto properties from names or dependencies. Parsing remains partial for complex macros, templates, token trees, XML, TOML, and YAML.
