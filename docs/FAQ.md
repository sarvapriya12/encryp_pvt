# FAQ

**Does it run my code?**
No. It reads files. The one exception is a flag you must pass yourself, `--verify-with`, which hands the repository to an external proof engine whose Go front end runs the Go tool chain.

**Does it send anything anywhere?**
Not when scanning. `feedback` sends a review you wrote and confirmed; `data update` downloads data when you ask; an update notice may check once a day on a terminal. `--offline` stops all of it. See `PRIVACY.md`.

**Why is a finding `unknown`?**
The code does not say which algorithm is used, for example the name comes from an environment variable. The tool reports that rather than guessing.

**Why was my use of a library not found?**
The scanner only recognises the API calls listed in its binding data. Coverage is strongest for Go, Java and Python and thinner for C, C++, JavaScript, TypeScript, Rust and C#. For a file that imports a crypto library but has no recognised call, the import is reported as `unknown`.

**Does it find hand-written cryptography?**
Partly. It recognises well-known algorithms written by hand (by their published constants or the shape of their rounds), data XORed with a repeating key, and ECB built in a loop. It does not recognise a cipher someone invented, RSA or elliptic-curve arithmetic, code that computes its tables while running, or disguised code.

**Why does a config line produce several findings?**
A list such as `ssl_ciphers` enables every entry, so each is reported.

**Is a `quantum-vulnerable` finding urgent?**
Key establishment (RSA key transport, DH, ECDH) ranks high, because traffic recorded now could be decrypted later. Signatures rank medium. The dates in the NIST profile come from the named publications.

**Can I rely on it for compliance?**
Treat it as an inventory aid. Several facts in the data are marked unverified, and the `eu` and `uk` profiles cover only the quantum transition.
