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

## Project state
| Document | What it covers |
|---|---|
| [result.md](result.md) | latest measured results and how far to trust them |
| [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) | the engine restructure measured against the frozen baseline |
| [HELDOUT_BENCHMARK.md](HELDOUT_BENCHMARK.md) | the held-out release benchmark and its status |
| [brain.md](brain.md) | decisions, research and a dated log, so a new session can resume |
| [PLAN.md](PLAN.md) | the original plan, kept for the reasoning |
| [decisions/](decisions/) | numbered decision records |

## History and third-party material
| Folder | What it holds |
|---|---|
| [history/](history/) | development notes, one folder per stage (`stages/`) |
| [third_party/](third_party/) | provenance of vendored JSON schemas, and `licenses/` (shipped with releases) |
