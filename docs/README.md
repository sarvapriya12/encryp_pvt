# Documentation

Start with the [project README](../README.md). Each topic has one document.

```mermaid
flowchart LR
  U[Use it] --> USAGE[USAGE: commands, formats, questions]
  U --> PRIV[PRIVACY and SECURITY]
  Z[Understand it] --> ARCH[ARCHITECTURE: the pipeline]
  Z --> FS[FINDINGS_SCHEMA]
  Z --> KS[KNOWLEDGE_SCHEMA]
  Z --> PI[PROOF_INTEGRATION]
  O[Ship it] --> PUB[PUBLISHING: branches, release, public repo]
  O --> DIST[DISTRIBUTION: signed data and app updates]
```

| Document | What it covers |
|---|---|
| [USAGE.md](USAGE.md) | commands, flags, exit codes, output formats, common questions and limits |
| [../PRIVACY.md](../PRIVACY.md), [../SECURITY.md](../SECURITY.md) | what is and is not sent anywhere; reporting problems |
| [ARCHITECTURE.md](ARCHITECTURE.md) | the pipeline, where each package sits, where to make a change |
| [FINDINGS_SCHEMA.md](FINDINGS_SCHEMA.md) | the finding record every output is built from |
| [KNOWLEDGE_SCHEMA.md](KNOWLEDGE_SCHEMA.md) | the JSON knowledge base, and the public subset |
| [PROOF_INTEGRATION.md](PROOF_INTEGRATION.md) | how a finding can be upgraded by the separate proof engine |
| [PUBLISHING.md](PUBLISHING.md) | branches, the release tag, the build server, the public repository |
| [DISTRIBUTION.md](DISTRIBUTION.md) | how signed knowledge updates and app updates reach users |
| [decisions/](decisions/) | numbered decision records |
| [third_party/](third_party/) | provenance of vendored JSON schemas, and `licenses/` (shipped with releases) |
