# Documentation

Start with the [project README](../README.md). Everything else is grouped by what you want to do.

## Use the tool
| Document | What it covers |
|---|---|
| [USAGE.md](USAGE.md) | commands, flags, exit codes, output formats |
| [FAQ.md](FAQ.md) | common questions and limits |
| [DISTRIBUTION.md](DISTRIBUTION.md) | how signed knowledge updates reach users |
| [../PRIVACY.md](../PRIVACY.md), [../SECURITY.md](../SECURITY.md) | what is and is not sent anywhere; reporting problems |

## Understand it
| Document | What it covers |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | the pipeline, where each package sits, where to make a change |
| [FINDINGS_SCHEMA.md](FINDINGS_SCHEMA.md) | the finding record every output is built from |
| [KNOWLEDGE_SCHEMA.md](KNOWLEDGE_SCHEMA.md) | the JSON knowledge base: entities, bindings, signals, policies |
| [PROOF_INTEGRATION.md](PROOF_INTEGRATION.md) | how a finding can be upgraded by the separate proof engine |

## Decisions
| Document | What it covers |
|---|---|
| [decisions/](decisions/) | numbered decision records |

## Third-party material
| Folder | What it holds |
|---|---|
| [third_party/](third_party/) | provenance of vendored JSON schemas, and `licenses/` (shipped with releases) |
