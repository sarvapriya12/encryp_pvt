# Task: Stage 09 readers (languages, configs, manifests, PEM) for encryp-inv

Plan: stages/09-more-languages/plan.md (read it fully). This copy already contains stages 01 to 05, 11 and 12. The scanner (stage 06) is being built elsewhere and is NOT in this copy, so you build ONLY the READERS and their corpus tests. Do not write binding data and do not touch the scanner.

## What to build
Readers implementing `observe.Reader` (see internal/core/observe), one package each, patterned on the finished readers internal/core/readers/{golang,python,java} (read their code, tests and stages/05-readers-go-python-java/answers/report.md for the conventions: symbol conventions, constant folding with provenance, comments/strings never produce observations, partial results on syntax errors, no panics):
- internal/core/readers/c (C and headers: OpenSSL EVP and legacy calls, macros/constants such as RSA_PKCS1_PADDING, EVP_aes_128_ecb(), libsodium, Botan, CNG calls: calls, #include as imports, #define constants, enclosing function, `#if 0` is not proof of use)
- internal/core/readers/cpp (C++ incl. Crypto++, Botan: namespaces, templates, constructors)
- internal/core/readers/js and internal/core/readers/ts (Node crypto, WebCrypto subtle, CryptoJS, jsonwebtoken, noble, forge: imports/require/ESM, member call chains, object-literal options as config-key or args, string constants; TS shares the JS logic; type keywords are not literals; overload signatures are not calls)
- internal/core/readers/rust (RustCrypto crates, ring, rsa, rand RNG types, reqwest/rustls verification switches: `use` imports and aliases, path calls, method calls, macro arguments are unparsed token trees: scan them with a token-level fallback)
- internal/core/readers/csharp (System.Security.Cryptography, BouncyCastle, HttpClientHandler validation callbacks, using directives/aliases, string interpolation holes)
- internal/core/readers/config (nginx, sshd_config, Java .properties, YAML: emit `config-key` observations with key, value, line; TLS versions, cipher lists, KEX/MAC lists, JWT alg, hash settings, endpoints; plus decomposition of TLS cipher-suite and SSH algorithm strings is a DATA job, so readers only emit the raw list items as separate args)
- internal/core/readers/manifest (go.mod, pom.xml, requirements.txt, package.json, Cargo.toml, .csproj: emit `dependency` observations (name, version); presence only, never usage)
- internal/core/readers/pem (PEM/DER with encoding/pem and crypto/x509 and encoding/asn1; emit `pem` observations with key type and size read from the DER, curve, certificate signature algorithm OID/name as reported by the library, validity; handle sha1WithRSA certificates, unsupported algorithms and the empty/invalid PEM without crashing; Value fields carry facts read from the bytes, no algorithm knowledge beyond what encoding/x509 already reports; no cgo)

Hard rules (from CLAUDE.md and prompt.md section 4): standard library only in internal/core (the ONLY third-party module allowed is the already-present github.com/odvcencio/gotreesitter v0.59.0, and ONLY behind the build tag `gotreesitter_no_copyleft` exactly as internal/core/readers/java does it, with a stdlib tokenizer fallback and a test that the default build has no gotreesitter in `go list -deps`; simplest and acceptable: write tokenizer-based readers like the Python reader and add a tag-gated tree-sitter path only where it clearly improves results). Readers hold NO algorithm knowledge: no algorithm names or lists of crypto functions in code (there is a tripwire test pattern in tests/core/observe_rules_test.go and the Python reader tests; apply it to your sources). Do NOT special-case corpus file names or case ids. Never emit observations from comments or prose strings. Handle empty, binary-looking, BOM, CRLF, lone CR and invalid UTF-8 input without panicking. Use line helpers in internal/core/walk/lines.go. No network, no new dependencies, no git.

## Corpus and tests
Fixtures: D:\Encryp\test_repos\{c,cpp,javascript,typescript,rust,csharp,config,manifests,pem} with cases.json and ground_truth.jsonl (README.md there defines labels; never edit the corpus). Read it by path (tests skip with a message if the directory is missing; env ENCRYP_TEST_REPOS overrides). For every TP case assert an observation exists at the labelled line with the right symbol/args or key/value; for every TN case assert nothing call/literal-like comes from the commented or prose text. Add one fuzz target per reader named `FuzzCreader`, `FuzzCppreader`, `FuzzJsreader`, `FuzzTsreader`, `FuzzRustreader`, `FuzzCsreader`, `FuzzCfgreader`, `FuzzMfreader`, `FuzzPemreader` and run each for 15 seconds (`go test -fuzz=FuzzX -fuzztime=15s ./tests/core`).

## Ownership (edit ONLY these)
- internal/core/readers/{c,cpp,js,ts,rust,csharp,config,manifest,pem}/**
- tests/core/readers_<name>_test.go and readers_<name>_fuzz_test.go (all tests share `package core_test`: prefix every helper and test name with the reader prefix `creader`, `cppreader`, `jsreader`, `tsreader`, `rustreader`, `csreader`, `cfgreader`, `mfreader`, `pemreader`; never define flag.Bool("update"))
- stages/09-more-languages/answers/** (report.md, verification.md with REAL command output, decisions.md, open-questions.md, and a per-language coverage table: corpus TP x/y, TN x/y)
Do not edit anything else. If observe or walk need a change, write it in open-questions.md instead.

## Environment notes
Windows 11, Go 1.26 with language level 1.23. Go build cache: this copy has GOCACHE set for you. `go test -race` does not work here; do not use it. Python 3 and OpenSSL exist on PATH if you need them for PEM checks (`MSYS_NO_PATHCONV=1` before openssl -subj).

## Gate before you finish
`gofmt -l .` prints nothing; `go vet ./...`; `go test ./... -count=1`; `go build ./...` with CGO_ENABLED=0; fuzz runs done. Be honest: record failures and weak languages in answers/report.md instead of hiding them. Finish with a short summary message: per-language TP/TN counts, fuzz results, deviations, open issues.

Note: this copy may contain a partial scanner (internal/core/scan, internal/commands/scan.go) copied while another agent was mid-edit. Do not touch, build on, or fix it; ignore any failure confined to it.
