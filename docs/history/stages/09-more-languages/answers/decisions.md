# Stage 09 decisions

- Select config and manifest readers by the walker's file kind. Syntax labels such as JSON and TOML do not identify whether the file is a dependency manifest or a runtime configuration.
- Emit a whole-name dependency observation as `mentioned` by default; it records package presence without claiming API usage. Other string mentions remain behind `--mentions`.
- Keep a hybrid KEM as one finding when its relation contains both classical and PQ parts. Splitting it into separate findings would imply the classical part was chosen alone.
- Suppress a config-key binding when its reader also emitted a call for the same line and symbol. The call holds the decomposed list and avoids double-counting the same directive.
- Retain the six known reader gaps. A new observation kind needs a general consumer and dedicated tests; a corpus-only reference hook would create unjustified findings.
- Keep unverified API facts in binding sources (`verify: true`). Unread SSH/TLS aliases were removed from primary-confirmed entities rather than marking those entities unverified wholesale.
