#!/usr/bin/env bash
# Fetches public repositories used to try the scanner on real code. They are
# read only: nothing in them is ever built, installed or run.
#
# Usage: tools/fetch_real_repos.sh [destination]   (default: _workspace/real_repos)
#
# The destination is outside this project and outside the labelled corpus.
# Repositories already present are left alone. fetched.tsv records the commit
# each one is at.
set -u

dest="${1:-$(cd "$(dirname "$0")/.." && pwd)/_workspace/real_repos}"
mkdir -p "$dest"

export GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1
git_safe() {
  git -c core.hooksPath=/dev/null -c core.symlinks=false -c core.longpaths=true \
      -c core.autocrlf=false "$@"
}

# name | owner/repository | directories to check out (empty: everything)
list='
owasp-benchmark-java|OWASP-Benchmark/BenchmarkJava|
cryptoapi-bench|CryptoGuardOSS/cryptoapi-bench|
java-jjwt|jwtk/jjwt|
py-pycryptodome|Legrandin/pycryptodome|
py-cryptography|pyca/cryptography|src tests docs
py-paramiko|paramiko/paramiko|
py-pyjwt|jpadilla/pyjwt|
py-liboqs|open-quantum-safe/liboqs-python|
go-xcrypto|golang/crypto|
go-circl|cloudflare/circl|
go-age|FiloSottile/age|
c-openssl-demos|openssl/openssl|demos apps
c-openssh|openssh/openssh-portable|
c-argon2|P-H-C/phc-winner-argon2|
c-libsodium|jedisct1/libsodium|src test
cpp-botan|randombit/botan|src/examples src/cli
cpp-cryptopp|weidai11/cryptopp|
cs-runtime-crypto|dotnet/runtime|src/libraries/System.Security.Cryptography/tests src/libraries/Common/tests/System/Security/Cryptography
cs-jose-jwt|dvsekhvalnov/jose-jwt|
js-forge|digitalbazaar/forge|
js-crypto-js|brix/crypto-js|
js-jsonwebtoken|auth0/node-jsonwebtoken|
ts-jose|panva/jose|
rust-rustls|rustls/rustls|
rust-rage|str4d/rage|
conf-nginx|h5bp/server-configs-nginx|
conf-hardening|dev-sec/ansible-collection-hardening|
pq-oqs-demos|open-quantum-safe/oqs-demos|
'

failed=0
while IFS='|' read -r name repo dirs; do
  [ -n "$name" ] || continue
  target="$dest/$name"
  if [ -d "$target/.git" ]; then
    echo "have     $name"
    continue
  fi
  url="https://github.com/$repo.git"
  if [ -n "$dirs" ]; then
    git_safe clone --quiet --depth 1 --no-tags --filter=blob:none --no-checkout "$url" "$target" &&
      git_safe -C "$target" sparse-checkout set --cone $dirs &&
      git_safe -C "$target" checkout --quiet
  else
    git_safe clone --quiet --depth 1 --no-tags "$url" "$target"
  fi
  if [ $? -eq 0 ]; then
    echo "fetched  $name"
  else
    echo "FAILED   $name ($repo)"
    failed=1
  fi
done <<<"$list"

{
  printf 'name\turl\tcommit\n'
  for d in "$dest"/*/; do
    [ -d "$d.git" ] || continue
    printf '%s\t%s\t%s\n' "$(basename "$d")" "$(git -C "$d" remote get-url origin)" "$(git -C "$d" rev-parse HEAD)"
  done
} >"$dest/fetched.tsv"

exit $failed
