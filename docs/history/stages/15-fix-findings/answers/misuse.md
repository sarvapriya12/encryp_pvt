# Group F: misuse checks (problem 2)

## What is reported now

Seven candidate signals in `data/knowledge/signals.json`:

| Rule | Meaning |
|---|---|
| `hard-coded-key` | a key written in the source is given to a cipher, MAC or token call |
| `hard-coded-password` | a password written in the source (key derivation, key store) |
| `static-iv` | an IV or nonce written in the source |
| `static-salt` | a salt written in the source |
| `predictable-seed` | a seed written in the source given to a secure random generator |
| `trust-all-certificates` | a certificate check that accepts everything |
| `hostname-check-bypass` | a hostname check that accepts everything |

"Written in the source" covers a literal, an array of literals, a conversion or
copy of one, a variable that only holds those, and a parameter that every caller
in the same file passes one. Which expressions count is data (`fixed_forms`).
The value is never printed in any output format.

## Measured

CryptoAPI-Bench, vulnerable cases found. It was read while making these checks,
so it is **not** an independent measure.

| Category | Found |
|---|---|
| dummycertvalidation | 3 of 3 |
| dummyhostnameverifier | 1 of 1 |
| http | 6 of 6 |
| predictablepbepassword | 5 of 8 |
| predictablekeystorepassword | 4 of 7 |
| staticinitializationvector | 4 of 8 |
| pbeiteration | 3 of 7 |
| staticsalts | 3 of 7 |
| predictablecryptographickey | 2 of 8 |
| predictableseeds | 3 of 13 |
| impropersslsocketfactory | 0 of 1 |

No false alarms on the corrected cases of these categories, except one http case
where a branch replaces the URL with https (the http literal is still in the
code). The weak-algorithm categories count their path-sensitive cases as false
alarms for the same reason: the weak call is written and runs, then the object
is replaced. An inventory should report it.

On the real repositories there was one hit outside test and benchmark code: a
static IV in a test-vector generator in `py-cryptography`.

The HTTP row used to read 0 of 6 because the report script did not count the
`missing-crypto` flag. The findings were there.

## Fixed on the way

- Two messages quoted the whole source line, which could print a secret. They now
  give only the call name. This was there before these checks.
- A URL held in a variable was reported twice (at the value and at the use).

## Not covered

- Values that come through another class, file, collection or map.
- A parameter reassigned inside the function.
- A raw `SSLSocket` that never turns hostname checking on. That is a check that
  is missing, not one that is switched off, and wrappers that verify by hand
  would be reported wrongly.
- JavaScript, TypeScript and C# report no function definitions, so a parameter
  with the same name as a module constant can be judged fixed when it is not.
- The CWE sources of the seven signals are marked `verify`.
