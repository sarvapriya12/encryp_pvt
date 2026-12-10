# Stage 01 open questions and unconfirmed facts

## Entities flagged `verify: true` (23, excluded from verdicts by default)

Reasons are copied from each entity's `notes`:

| Entity | What is not confirmed |
|---|---|
| DES | 56-bit exhaustive search claim comes from the seed; FIPS 46-3 page read for scope only. |
| MD2, MD4 | `broken` tags not re-checked in a primary attack paper. |
| RC2, Blowfish | `legacy` is a judgment (no NIST approval, 64-bit block); Sweet32 reference is secondary. |
| XOR-cipher, LCG | Wikipedia only (secondary). |
| libc-rand | man page fetched, wording on security not re-read. |
| PBKDF1, EVP_BytesToKey | Legacy wording restates RFC 8018 / OpenSSL behaviour, not re-read verbatim. |
| Dual_EC_DRBG | Disallowed is from SP 800-131A Rev. 2 / SP 800-90A Rev. 1; `backdoored` rests on secondary reporting. |
| Keccak-256 | Padding difference vs SHA3-256 not re-read in FIPS 202. |
| BLAKE3, RIPEMD-160 | Security claims / level not checked against a standard. |
| Kyber, Dilithium, SPHINCS+ | Statement that they are not interoperable with FIPS 203/204/205 not re-read in detail. |
| Rainbow | Key-recovery claim cites ePrint 2022/214; the paper itself was not read. |
| Classic-McEliece | BSI advice reported by a secondary source; TR-02102 not read in primary form. |
| FrodoKEM, sntrup761 | Not standardised by NIST; specifications not read. |
| sntrup761x25519-sha512, mlkem768x25519-sha256 | Names listed in the IANA SSH registry; specifications not read. |

FN-DSA and HQC are tagged from the NIST PQC pages; no final FIPS 206 was seen when the data was written. Recheck.

## Policy

- Two NIST rules are `unverified`: `nist-des-disallowed` (the FIPS 46-3 withdrawal notice was not read, so the effective date 2005-05-19 and the wording are unconfirmed; do not rely on them) and `nist-md5-not-approved` (SP 800-52 Rev. 2 says MD5 is not NIST-approved; reading that as "disallowed" is an inference).
- IR 8547 mentions symmetric standards at the 112-bit security level being disallowed in 2030. No rule encodes this because the mapping to specific entities was not established. A later SP 800-131A revision (only the Rev. 3 draft page was fetched) may settle it.
- Dates for rules in force at publication use 2019-03-01 (SP 800-131A Rev. 2) and 2019-08-01 (SP 800-52 Rev. 2); real start dates are earlier and were not looked up. All rules carry `review_by` 2027-03-01. Revisions of both documents may exist or be coming; check before that date.
- Federal accelerated deadlines described in IR 8547 are not encoded (they apply to a class of systems, not to an algorithm), and the underlying orders were not read.
- No CNSA 2.0, BSI, ANSSI, EU or UK profile (primary documents not read).
- PBKDF2 iteration-count floors (SP 800-132) are not encoded: no rule kind carries an iteration parameter. A `min-iterations` kind may be wanted.

## Names and aliases

- Ecosystem names were machine-checked (see verification.md), but flat `aliases` (for example `AES256`, `TripleDES`, `RSA/ECB/PKCS1Padding`) are conventional spellings listed without a per-alias source.
- JCA `RSA/ECB/PKCS1Padding` maps to `RSAES-PKCS1-v1_5` (the JCA "ECB" is a misnomer for a single block); mapping `RSA` alone (JCA default transformation) is left to bindings.
- Only a subset of TLS suites and SSH kex names are entities. The IANA TLS registry has hundreds; stage 06/09 should decide whether to parse suite names instead.
- .NET names were checked against saved documentation pages; newer post-quantum .NET types are not listed.
- RustCrypto names were checked against saved RustCrypto documentation pages only.

## For the orchestrator or the user

- Command table is unchanged (`knowledge` was already registered); no wiring needed.
- After other stages add files under `data/knowledge/bindings/` (stages 06/09) or edit `signals.json` (stage 10), run `go run . knowledge lock` or `TestEmbeddedDataMatchesLock` and `knowledge check` will fail. That is the intended guard.
- Bindings: the data directory exists in the schema but no binding data ships (out of scope). `knowledge check` reports `bindings: 0`.
- Decide whether stale `review_by` should fail CI (`--fail-on-stale`) once a release process exists.
