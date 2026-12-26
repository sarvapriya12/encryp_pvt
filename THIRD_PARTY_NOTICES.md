# Third-party notices

`encrypp-inv` is licensed under Apache-2.0 (see `LICENSE`). Release binaries also contain:

| Component | Version | Licence | Text |
|---|---|---|---|
| Go standard library and runtime | the toolchain that built the binary | BSD-3-Clause | `docs/third_party/licenses/go-LICENSE.txt` |
| github.com/odvcencio/gotreesitter | v0.59.0 | MIT | `docs/third_party/licenses/gotreesitter-LICENSE.txt` |
| tree-sitter grammars vendored by gotreesitter | pinned by gotreesitter | mostly MIT, see list | `docs/third_party/licenses/gotreesitter-grammar-notices.txt` |

gotreesitter is linked only in builds with the tag `gotreesitter_no_copyleft`, which is the tag release builds use. The tag leaves out the grammars with GPL-3.0 and MPL-2.0 upstream licences that the notice file lists. Do not build releases with gotreesitter imported without this tag (see `docs/decisions/0001-parser.md`).

The download site (`deploy/download-host`) serves two fonts under the SIL Open Font License 1.1: Inter Tight and IBM Plex Mono (the page, and the demo video renderer in `tools/demo-video/fonts/`). They are not part of any release binary; the licence texts sit next to them in `deploy/download-host/public/fonts/` and `tools/demo-video/fonts/`.

The CycloneDX and SARIF schema copies in `docs/third_party/` are used by tests only and are not part of the binary; see `docs/third_party/PROVENANCE.md`.
