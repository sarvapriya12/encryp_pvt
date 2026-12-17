# Public Tier (`core` channel)

The public repository ships or exports a small, generic subset of the knowledge base (`core` channel) while the full knowledge base is delivered as signed updates (`full` channel). The knowledge schema (`schema_version: 1`) is unchanged.

## Selection rule

"Generic" means the widely documented, textbook primitives and standard-library entry points only:

- **Primitives**: AES (ECB, CBC, CTR, GCM modes), ChaCha20-Poly1305, SHA-2, SHA-3, MD5, SHA-1, HMAC, RSA, ECDSA, Ed25519, ECDH/X25519, DES/3DES/RC4 as the classic weak examples, TLS and SSH basics, PBKDF2, and bcrypt.
- **Bindings**: language standard libraries and the single most common library per language (for example Java JCA, Python `hashlib`/`hmac`/`ssl`, Go `crypto/*`, Node `crypto`, OpenSSL basic calls).
- **Excluded**: long-tail libraries, protocol-operation and receiver bindings, MLS/OpenMLS, post-quantum depth, all non-NIST policy profiles (`bsi`, `eu`, `uk`), and signals beyond three basic ones.

The explicit hand-curated ID list lives in [`tools/bundle/tiers/public.json`](../tools/bundle/tiers/public.json). Target size is roughly 10% by count of entities and bindings; exact counts are printed by `export-public` without padding.

## Exporting

```sh
go run ./tools/bundle export-public --tiers tools/bundle/tiers/public.json --out dist/public-knowledge
```

`export-public` never uses the network. It:

1. Copies only the listed items from `data/knowledge` (or `--data <dir>`).
2. Closes the entity set over required dependencies: parents of kept entities, parts of kept `composed_of` entries, replacement targets (`replaced_by.to`) and their entities for kept `from` entities, and entities referenced by kept bindings, constructions, and parameter specs.
3. Drops any `composed_of` or `replaced_by` entry whose source side is not kept, and drops any policy profile with zero kept rules.
4. Rewrites `LOCK.json` and validates the exported tree with `knowledge.Load` and `knowledge.Check`, failing if anything does not validate.
5. Prints the kept/full counts and percentages per file type.
