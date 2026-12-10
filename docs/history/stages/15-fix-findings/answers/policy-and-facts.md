# Group G: policy profiles, unconfirmed facts, MLKem.Generate, release checks

## Problem 17: policy profiles

Added `bsi`, `eu` and `uk` next to `nist` (`data/knowledge/policies/`). Each rule
quotes the document's words and cites it. All were read on 2026-12-10.

| Profile | Document | Note |
|---|---|---|
| `bsi` | BSI TR-02102-1 version 2026-01, and BSI's Classic McEliece note of 29.09.2026 | read from the PDFs |
| `eu` | Coordinated Implementation Roadmap, Part 1, version 1.1 (11.06.2025) | read from the PDF |
| `uk` | NCSC, Timelines for migration to PQC (20.03.2025) | read from the web page |

Two readings are ours and are written in the rule notes:

- The EU dates depend on the risk class of a use, which a scanner cannot know.
  The high-risk date (after 2030) is reported as deprecation, the medium-risk
  date (after 2035) as disallowance.
- The UK dates are targets, not prohibitions. "By 2035" is read as the end of 2035.

**No CNSA 2.0 profile.** The NSA documents refused automated fetching (HTTP 403)
and no secondary summary was used.

BSI's next version is expected in early 2027 and says it will revise Classic
McEliece. The rules have `review_by` 2027-03-01.

## Problem 18: facts marked `verify`

Entities flagged unconfirmed: 32 before, 9 after. This matters because a flagged
entity gets no policy verdict.

Still flagged, and why:

| Entity | Reason |
|---|---|
| `Dual_EC_DRBG` | the `backdoored` tag is our judgement; NIST's page does not use the word. This also keeps its verdict hidden |
| `EVP_BytesToKey` | the OpenSSL warning was not read word for word |
| `sntrup761` | the algorithm's own site did not load |
| `sntrup761x25519-sha512`, `mlkem768x25519-sha256` | specifications not read |
| `XOR-cipher`, `LCG` | only a secondary source |
| `BLAKE3`, `RIPEMD-160` | security claims not checked against a standard |

Two NIST rules stay unverified (DES, MD5): reading "withdrawn" or "not approved"
as "disallowed" is our inference.

**Bindings:** about 510 source entries are still marked `verify`. The library
documentation they cite was not read. What was checked instead is that the
**names exist** in the installed libraries: Java (JDK 22 classes), Python
standard library, Node 24 `crypto`, and the 44 classic .NET types and methods
(.NET 8). All were found, apart from expected ones (browser spellings, a
Linux-only call). Argument positions were not checked, and OpenSSL, third-party
Python, Rust and JavaScript packages were not checked at all.

## Problem 19: MLKem.Generate

Microsoft's reference lists `GenerateKey` and no `Generate`. The rule was
removed. The labelled corpus calls `MLKem.Generate` at
`csharp/src/CryptoUse.cs:48`, so the strict score drops by one match
(159 to 158). The corpus was **not** edited.

## Problem 20: release and dependency checks

**Not done.**

- `go test -race`: cannot run natively here. Docker Desktop is installed but was
  not running.
- `govulncheck`, a lint of `ci.yml`, and `goreleaser check`: the command that
  would download and run them was refused by the permission system. Not retried.
- CI has never run, because nothing has been pushed.
