# Stage 06 open questions

1. **jwt "none" label.** The corpus expects the algorithm string `none`; the knowledge base entity is `JWS-none`. Either the label should name the entity or the entity needs an alias. Adding `none` as a whole-name alias would make every config value `none` (for example `cipher: none`) resolve to a JWS algorithm. Needs an owner decision; I changed neither.
2. **Greedy pairing in the scorer.** `go-tls10-min` is missed in strict mode only because the signal label on the same line pairs with the TLS finding first. Does the scorer need a per-label-kind pairing (signals only against signal findings)? Left unchanged by instruction. Will resolve itself if stage 10 emits a signal finding on that line.
3. **Composite default.** `parts` reports the hash half of `SHA256withRSA` as a second finding; the corpus labels only the RSA half. Keep `parts` (plan) or relabel the corpus?
4. **ECDSA vs ECDH for `ec.generate_private_key`.** Ambiguity is the honest answer today. Resolving by use site needs correlation like the mode rule (look for `ECDSA(...)`, `.sign`, `.exchange` on the same variable), which needs variable tracking the readers do not provide.
5. **Wrappers.** `hashlib.new(name)` in a helper is reported as unknown at the definition. Call-site resolution is stage 08.
6. **Unverified binding facts.** The new liboqs and Java bindings carry `verify: true` sources (README and API pages not fetched in primary form). The Java default-mode claim (`Cipher.getInstance("AES")` means AES/ECB/PKCS5Padding in the default JCA providers) should be confirmed against the JCA documentation before it is treated as verified.
7. **Flags are a provisional translation** of entity status and quantum facts; the real flag/severity policy waits for stage 07 policy work.
8. **Java is not import-gated.** A same-named local class that resolves through the wildcard or `java.lang` fallback could nominate a binding. Low risk, not measured.
9. **`commands.go` helpText is stale** (it does not list the new `scan` flags); help for `scan` itself is correct.
10. **Scratch data from another agent.** A `zz_scanbind_dump` directory was an earlier agent's scratch and was not touched by this step.
