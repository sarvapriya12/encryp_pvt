# Stage 09 open issues

1. The strict feedback rule demands call/config-key/PEM evidence for every TP/UNK line, but six labels point to syntax that is none of those kinds: c-rsa-pkcs1, c-handwritten-chacha, ts-ml-kem, rs-ring-gcm, rs-rsa-pkcs1, and rs-ml-kem. The reader can record imports or constants where appropriate, but the required kinds would be invented. These strict assertions remain failing.
2. The full suite also needs the score mini corpus under tests/core/testdata/score/corpus. That directory has no ground_truth.jsonl; its tests and the corpus are outside Stage 09 ownership.
3. gofmt -l . sees a generated .gotmp testmain file. The workspace cache directories are outside ownership, and automatic policy review rejected a guarded Remove-Item of them. All owned files are formatted.
4. The observe schema allows Args only on call and PEM observations. Config list items therefore use a companion call-shaped observation. A future schema change could permit Args on KindConfigKey and remove that shape mismatch.
5. The source tokenizer is intentionally partial. Complex preprocessor conditions, C++ template parsing, Rust token-tree syntax, advanced YAML/TOML/XML, and expression-bodied scopes need additional fixtures and parser work. The scanner and binding data are outside this task.
