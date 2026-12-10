# Stage 09 decisions after feedback

- Each source language owns its parsing decisions. internal/core/readers/cfamily supplies byte lexing, scope/call extraction, argument folding, and JS-style import utilities. Source readers contain no crypto algorithm tables or function allowlists.
- C and C++ mask #if 0 branches while retaining byte offsets, so observations keep original lines. Other conditional compilation remains partial. A macro reference such as RSA_PKCS1_PADDING is not turned into a fake call.
- A call chain emits each actual call once: the inner call and the outer call with receiver syntax such as a.b().c. Import aliases resolve at the root, including named JS imports and Rust use aliases. Literal arguments retain their type; same-file foldable constants retain a resolved value and provenance.
- Identifier, member, and type names are syntax rather than literals. A local let/var/const binding is not a config key. Source config keys are only object or struct fields and property assignments. TypeScript type-only imports and overload signatures are not runtime evidence.
- Config observations retain the raw key and value. The observe schema permits arguments only on call and PEM observations, so a companion call-shaped observation holds individual list items. This is a schema limitation, not a source function call.
- Manifest observations are KindDependency for presence, including non-security dependencies. No usage or risk is inferred.
- PEM key type, size, curve, signature algorithm/OID, and validity come from parsed DER through encoding/pem, crypto/x509, and encoding/asn1. The PEM reader mentions Go standard-library key types only to decode DER; this is the allowed exception to the algorithm-word tripwire. Invalid/empty PEM emits nothing.
- The six strict source corpus misses are left failing because their labelled lines contain only references, a function definition, or an import. Emitting call/config/PEM evidence there would contradict the source.
