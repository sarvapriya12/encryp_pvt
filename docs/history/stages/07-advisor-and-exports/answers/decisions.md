# Stage 07 decisions
- Only resolved findings get advice; ambiguous and unknown ones are left alone.
- Unverified policy rules need `--include-unverified`. Unverified **replacements** are shown, marked "unconfirmed": otherwise RSA, ECDSA and EdDSA signatures would get no advice at all.
- Public-key encryption is also checked against key-establishment rules (it is how keys are transported).
- A policy verdict adds the flag `deprecated` or `weak` only once its date is reached, so `--fail-on` does not fail on future dates.
- Quantum-vulnerable key establishment ranks high (recorded traffic can be decrypted later); quantum-vulnerable signatures rank medium.
- CBOM leaves out `classicalSecurityLevel` when an entity has several key sizes.
- CBOM omits `algorithmFamily` and `ellipticCurve`: their value lists are in a schema file we do not hold.
- Exports carry no timestamp or serial number, so output is reproducible.
