# Stage 05 open questions

- User: should the grammar runtime be forked or vendored without the GPL/MPL scanners so the tree-sitter parser can be in the default build? (Needed for stage 09 languages if the tokenizer is not good enough there.)
- Stage 06: family granularity (scorer compares entity ids without parent climbing): readers give raw symbols, the matcher must emit `AES` plus `key_bits`.
- Stage 08: needs a definition observation for one-hop wrappers and for the two Python `def`-labelled corpus cases.
- Java 21+ syntax and Python 3.14 template strings are not covered.
- Per-reader open questions: `go-reader/notes.md`, `java-reader/open-questions.md`, `python-reader/open-questions.md`.
