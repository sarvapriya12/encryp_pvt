# Group C (items 10, 11)

Done 2026-12-10.

## What changed

- New `internal/core/readers/shell`: reads `openssl` and `ssh-keygen` commands
  from shell scripts and Dockerfiles (key sizes, curves, digests, ciphers,
  PBKDF2 iterations, protocols, TLS cipher lists, groups). Comments, quoted
  text and here-documents are not commands; a `$VARIABLE` stays unknown.
  Fuzzed for 40 seconds, no failure.
- YAML lists under keys that name SSH or TLS algorithms (`ssh_ciphers_*`,
  `ssh_macs`, `sshd_kex`, `ssh_host_key_algorithms`, `tls_ciphers`) are read
  item by item, as evidence `mentioned`, confidence low.
- OpenSSH names added after reading the OpenBSD manual pages: the `-etm` MACs,
  more key-exchange names, the `-sk` key types.

## Limits

- Other commands (`md5sum`, `gpg`, `keytool`) and commands inside CI YAML,
  Makefiles or quoted `sh -c` strings are not read.
- Still unknown on purpose, no confirmed entry: `umac-*`, `hmac-ripemd160`,
  `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, `sntrup4591761x25519-sha512`,
  `secp192r1`.

## Measured

Real repositories gained about 200 findings (conf-hardening went from 0 to 42,
pq-oqs-demos from 10 to 45). Most unknown ones are shell variables. Corpus
score unchanged. The shell findings were spot-checked, not labelled, so there
is no precision figure for them.
