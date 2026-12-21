# encrypp-inv

A local, open-source command-line tool that scans a source repository, without executing it, and reports where cryptography is used, what is weak or quantum-vulnerable, what to replace it with, and where protection may be missing.

**Status: unreleased.** It works from source. There are no published packages, no release signing keys and no hosted data or feedback server yet.

The held-out release benchmark and its current unmet status are documented in [docs/HELDOUT_BENCHMARK.md](docs/HELDOUT_BENCHMARK.md).

## The app

`Encrypp` (any capitalisation) opens a small full-screen menu in any terminal: **Scan** (pick a folder, run or cancel, see the count and time taken, open the full report; or paste a GitHub link and it clones the repository into a temporary folder, scans it and deletes the copy), **History** (every run with its numbers), **About** and **Settings** (resync the knowledge data, choose where reports are saved).

Install with one command:

```
curl -fsSL https://encryp.xenon-sarvapriya.workers.dev/install.sh | sh                                    # Linux, macOS
curl.exe -fsSL https://encryp.xenon-sarvapriya.workers.dev/install.ps1 | powershell -NoProfile -ExecutionPolicy Bypass -Command -   # Windows
```

Then open a new terminal and type `Encrypp`.

**Scanning a GitHub link.** In the app choose Scan, then "GitHub link", and paste `https://github.com/<owner>/<repo>` (a `/tree/<branch>` link scans that branch). The app needs `git` (git-scm.com). It checks the link, clones a shallow copy into its own temporary folder, scans it, deletes the copy and saves the usual reports under the repository's name. For a private repository you have access to, it uses your saved git or GitHub CLI login if there is one, and otherwise asks for an access token (hidden, used once, never saved). The clone is never built or run. The installer checks the download against a published SHA-256 list, installs the app and the `encrypp-inv` scanner, and on Windows adds the folder to your PATH. From a clone, `go build ./cmd/encrypp` builds the app.

The app is a front end over the same engine. Scripts and CI keep using `encrypp-inv` below.

## Try it

```
go build -tags gotreesitter_no_copyleft -o encrypp-inv .
./encrypp-inv scan path/to/repository
./encrypp-inv scan path/to/repository --format sarif --output results.sarif
./encrypp-inv scan path/to/repository --format csv --output report.csv   # also: md, json, cbom
./encrypp-inv scan path/to/repository --fail-on weak
./encrypp-inv scan path/to/repository --policy bsi
./encrypp-inv scan path/to/repository --show-trace
```

Guides: [usage](docs/USAGE.md), [FAQ](docs/FAQ.md), [privacy](PRIVACY.md), [security](SECURITY.md).

## What it reads

| Input | Coverage |
|---|---|
| Go, Java, Python | strongest |
| C, C++, JavaScript, TypeScript, Rust, C# | the common APIs only |
| Config files (nginx, sshd, Spring, Ansible lists and similar) | listed settings only |
| Shell scripts and Dockerfiles | `openssl`, `ssh-keygen` and `sha256sum` commands |
| Browser templates and templated source | script portions and recognized calls; partial coverage shown |
| Other recognized source languages | qualified-call fallback; partial coverage shown |
| Dependency manifests, PEM/DER keys and certificates | yes |

## What it reports

- Algorithms, modes, key sizes and protocol versions in use.
- Weak, deprecated and quantum-vulnerable choices, with suggested replacements.
- Dated verdicts from a policy: `nist` (default), `bsi`, `eu` or `uk`.
- Possible misuse: hard-coded keys, passwords, IVs, salts and seeds; disabled certificate and hostname checks.
- Possible missing protection, such as plain `http://` endpoints.
- Some hand-written cryptography: well-known algorithms, repeating-key XOR, ECB built in a loop.

## How much to trust it

- A finding says what the code contains. It is not proof of a vulnerability.
- JSON findings carry a bounded, source-located `trace` and `trace_status`; `--show-trace` displays these in text. An `anchor-only` trace means the scanner recognized the call but has no supporting value path. Coverage records every visited file; `partial` means the file was only partially analyzed (a reader returned invalid observations, only embedded `<script>` or template blocks were read, HCL expressions were not fully resolved, or a token/lexical-only fallback reader was used).
- **A clean report does not mean there is no weak cryptography.** It misses invented ciphers, much indirect use, and libraries it has no rules for.
- Many facts about library APIs are marked unverified against their documentation.
- Measured numbers, and how far to trust them, are in [docs/result.md](docs/result.md).

## Layout

```
main.go              entry point
internal/commands/   command line: flags, output, exit codes
internal/core/       walker, readers, matcher, advisor, exporters, knowledge base
internal/datasync/   signed data updates      internal/feedback/   opt-in reviews
data/knowledge/      algorithm facts, library bindings, signals, policy rules
tests/               unit, command and end-to-end tests
docs/                guides, schemas, decisions, development history
tools/               test-repository scripts and the data bundle tool
deploy/              feedback server
```

Contributors: [CLAUDE.md](CLAUDE.md) has the working rules, [docs/brain.md](docs/brain.md) the decisions and state.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
