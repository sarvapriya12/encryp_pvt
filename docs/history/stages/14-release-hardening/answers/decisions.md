# Stage 14 decisions
- Release builds use `-tags gotreesitter_no_copyleft` (decision 0002).
- CI tests both the default and the tagged build.
- The release is a draft and every package publisher has uploading off, so a mistaken run publishes nothing under the placeholders.
- The Apache-2.0 text was copied from a module in the local Go module cache with the appendix placeholder restored; compare it with apache.org before publishing.
