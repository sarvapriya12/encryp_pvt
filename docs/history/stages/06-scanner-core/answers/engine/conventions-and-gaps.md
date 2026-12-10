# Conventions the engine relies on, and gaps found (stage 06 engine)

## What the engine assumes about observations (from the three readers)

1. A call observation's `Symbol` is exactly the binding's `symbol` (the data holds the fully qualified symbol; `library` is only the library name, used to tell libraries apart; corrected in step 5, see decisions.md): Go `crypto/rsa.GenerateKey` (import path + name), Python `hashlib.md5`, `cryptography.hazmat.primitives.ciphers.algorithms.AES`, Java `javax.crypto.Cipher.getInstance` (qualified through single-type imports). The engine indexes `(language, symbol)` exactly; several libraries may bind the same symbol.
2. Java names the reader could not qualify (wildcard imports, `java.lang`, same package) stay as written (`Cipher.getInstance`); the engine tries them under the file's `p.*` import observations and `java.lang`.
3. Go composite literal: one call (Symbol = qualified type, Args named by field) plus one config-key per field (Symbol `<type>.<Field>`, Value = folded value or source text). Bindings for a literal's fields should be written on the config-key symbol (`crypto/tls.Config.MinVersion`, parameter index 0 = the value). A config-key is treated as a call with one argument, its `Value`.
4. `Arg.Resolved` + `Provenance` mean a folded same-file constant or literal expression; the engine trusts them and copies provenance into `detail`.
5. An identifier argument that the reader did not fold is "as written"; only a dotted identifier whose first part is bound by an import of the file is looked up (qualified, then as written). Go: unaliased import name = last path element minus `/vN`; Python/Java: last element of the imported name; alias in `Value`.
6. An expression argument is a nested call when some call observation in the same function, at or after the outer call's position, has `Raw` equal to the argument's `Value`. This works for Go `elliptic.P256()`, Python `hashes.SHA256()`, `modes.ECB()` (all verified on the corpus dumps).
7. Observations are in canonical order (`observe.Sort` is applied anyway); `Function` is the correlation scope for mode folding.
8. Python keyword arguments keep `Name` but the engine addresses arguments by position only (see gaps).

## Conventions binding authors need (for the bindings agent)

- Fixed entity for a constructor-like symbol (`hashlib.md5` -> MD5; `crypto/elliptic.P256` -> P-256, type `curve`; `cryptography...hashes.SHA256` -> SHA-256; `modes.GCM` -> GCM; `padding.OAEP` -> RSAES-OAEP).
- A cipher object call (`crypto/aes.NewCipher`, `algorithms.AES`) should be a fixed `block-cipher` entity; a mode call (`cipher.NewGCM`, `modes.CBC`) a fixed mode/aead entity. The engine joins them (item 8 of decisions.md). They do not need an outer binding (`Cipher(...)`), but an outer binding with `entity_from` arg 0 / `mode` param arg 1 over nested calls also works, and then the nested calls are consumed.
- `ecdsa.GenerateKey(elliptic.P256(), ...)`: entity ECDSA + `{"arg":0,"as":"curve","parse":"curve"}`; `rsa.EncryptOAEP(sha256.New(), ...)`: entity RSAES-OAEP + `{"arg":0,"as":"hash"}`, and a fixed binding for `crypto/sha256.New` so that the nested call resolves.
- For `entity_from` strings use aliases in the data for every accepted spelling (`crypto/tls.VersionTLS10`, `AES/GCM/NoPadding`, `sha512_256`); the engine never strips or splits except the JCA transformation.

## Gaps (what blocks better results; none is fixed here)

Knowledge / bindings schema:
1. No way to say "this call only adds a parameter to an object created earlier" (Java `KeyPairGenerator.getInstance("RSA")` then `g.initialize(1024)`; Go `rsa.GenerateKey` is fine). The corpus labels `java-rsa-1024` on the `initialize` line with RSA+1024. Needs a binding field such as `entity_from_context` or a receiver-based correlation; today `initialize` cannot be bound and `getInstance("RSA")` reports a finding on the wrong line.
2. No way to bind a signal (`InsecureSkipVerify: true`, `setHostnameVerifier((h, s) -> true)`, `verify=False`, `alg: none`): a binding needs an entity, findings of kind `insecure-config`/`missing-crypto` have no algorithm. Needs a `signal`/`flags` field on a binding (stage 10 owns signals, but five corpus TPs per language depend on it).
3. No default for bare names: `Cipher.getInstance("AES")` is ECB in the JDK (corpus expects mode ECB); the engine only says "provider default applies". Needs a per-binding `default_mode` (or per-entity default) in data, never in code.
4. `ParamRule`/`ArgRef` address arguments by position only; Python keyword calls (`rsa.generate_private_key(public_exponent=65537, key_size=1024)`, `padding.OAEP(mgf=..., algorithm=...)`) work only when the keyword sits at its canonical position. Needs `name` in `ParamRule`/`ArgRef`.
5. Padding vocabulary: finding padding is the entity id (`RSAES-PKCS1-v1_5`) while the corpus writes `PKCS1v15`/`OAEP`; a JCA padding that is no entity is kept as written (`PKCS5Padding`). Field accuracy only.
6. `Binding` has no `ecosystem`; the engine derives it from the parse format (jose-alg -> jose, cipher-suite/protocol -> tls, ssh-name -> ssh, transformation -> jca, else none). OIDs and scoped names outside those cannot be requested.
7. RSA OAEP hash inside a JCA transformation (`OAEPWithSHA-256AndMGF1Padding`) is not decomposed (alias gives RSAES-OAEP, hash lost).

Observe / readers:
8. Go identifier args are not qualified by the reader (the engine does it from import observations); Python/Java wildcard imports give no candidate list; no `Arg` line (a nested call on a continuation line is matched by text only); no definition observation, so one-hop wrappers (`digest_with("md5")`) are not followed (stage 08); no lambda kind.
9. Correlation by function name only: two methods with the same name in one file (different classes) share a scope.

Engine limits (by design for now): no wrapper or constant propagation beyond the reader's same-file folding; no `implemented` evidence (hand-written crypto); `verified` never; `non-security` context never assigned; `--mentions` covers literal, constant, config-key and dependency values only.

## Notes for brain.md

Stage 06 engine (steps 2 to 4) built: `internal/core/scan` (Index, Engine.MatchFile, Run, FailOn, DefaultReaders), `encryp-inv scan [path] [--format text|json] [--output f] [--fail-on none|weak|quantum] [--rel-to dir | --path-prefix p] [--composite parts|primary] [--mentions] [--stats] [--workers N] [--max-size B] [--no-git] [--no-ignore] [--follow-symlinks]`. Binding match key is `(language, symbol)` (changed in step 5; the original `library + "." + symbol` key found nothing on the real data); nested call arguments and mode+cipher pairs are folded into one finding; composites split by `kb.Parts` (two findings for SHA256withRSA unless `--composite primary`); flags are a provisional translation of entity status/quantum facts. Tests use synthetic knowledge bases (`scanengKB`). Step 5 (baseline, schema additions) is in ../benchmark-baseline.md and ../decisions.md.
