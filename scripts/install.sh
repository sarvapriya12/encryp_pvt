#!/bin/sh
# Installs Encrypp on Linux and macOS:
#
#   curl -fsSL https://oss.encrypp.com/install.sh | sh
#
# It downloads the archive for this computer, checks that the checksum list is
# signed by the release key (when ssh-keygen is available), checks the archive's
# SHA-256 against that list, and installs `encrypp` (the app) and `encrypp-inv`
# (the scanner for scripts and CI) into ~/.local/bin. Then `Encrypp` opens the app.
#
# Settings by environment variable: ENCRYP_BASE_URL (where the files are),
# ENCRYP_INSTALL_DIR (where to install), ENCRYP_REQUIRE_SIGNATURE=1 (refuse to
# install when the signature cannot be checked, for example in CI).
set -eu

# ---- the only part that changes for another product ----------------------
PRODUCT=Encrypp
ARCHIVE_PREFIX=encrypp               # archives are <prefix>_<os>_<arch>.tar.gz
BINARIES="encrypp encrypp-inv"       # installed from every archive; the first is the main program
ALIASES="Encrypp ENCRYPP encrp"      # extra names linked to the main program
SIGN_NAMESPACE=encrypp-release       # what SHA256SUMS.sig was signed for
SIGNERS='__SIGNERS__'                # trusted signers, "|" between entries; filled in at release time
DEFAULT_BASE=__BASE_URL__            # filled in at release time
# ---------------------------------------------------------------------------

BASE=${ENCRYP_BASE_URL:-$DEFAULT_BASE}
BASE=${BASE%/}   # a trailing slash would make "//SHA256SUMS", which some hosts refuse
# A folder that is already on the PATH is used when there is one, so the commands
# work in this very terminal: a script cannot change the PATH of the terminal that
# started it, only a folder already on it helps.
if [ -n "${ENCRYP_INSTALL_DIR:-}" ]; then DEST=$ENCRYP_INSTALL_DIR
else
  DEST=$HOME/.local/bin
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *":$HOME/bin:"*) [ -d "$HOME/bin" ] && DEST=$HOME/bin ;;
  esac
fi

say() { printf '%s\n' "$*"; }
die() { printf 'Encrypp install failed: %s\n' "$*" >&2; exit 1; }

case "$BASE" in __*|*.invalid*) die "no download host is set; run with ENCRYP_BASE_URL=https://your-host" ;; esac

os=${ENCRYP_OS:-$(uname -s | tr 'A-Z' 'a-z')}
case "$os" in linux|darwin) ;; *) die "unsupported system '$os' (Windows: use install.ps1)" ;; esac
arch=${ENCRYP_ARCH:-$(uname -m)}
case "$arch" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) die "unsupported processor '$arch'" ;; esac

command -v curl >/dev/null 2>&1 || die "curl is needed"
command -v tar >/dev/null 2>&1 || die "tar is needed"

tmp=$(mktemp -d) || die "cannot make a temporary folder"
trap 'rm -rf "$tmp"' EXIT INT TERM

file=${ARCHIVE_PREFIX}_${os}_${arch}.tar.gz
say "Downloading $PRODUCT for $os/$arch ..."
curl -fsSL "$BASE/SHA256SUMS" -o "$tmp/SHA256SUMS" || die "cannot download $BASE/SHA256SUMS"

# The checksum list must be signed by the release key. A signature that is
# missing or wrong stops the install whenever ssh-keygen can check it; without
# ssh-keygen the installer says so and carries on, unless the signature is required.
require=${ENCRYP_REQUIRE_SIGNATURE:-0}
case "$SIGNERS" in
  __*|"")
    [ "$require" = 1 ] && die "ENCRYP_REQUIRE_SIGNATURE=1, but this copy of the installer has no signer list"
    say "note: this copy of the installer has no signer list; only the checksum is checked." ;;
  *)
    if command -v ssh-keygen >/dev/null 2>&1; then
      curl -fsSL "$BASE/SHA256SUMS.sig" -o "$tmp/SHA256SUMS.sig" || die "cannot download $BASE/SHA256SUMS.sig (the checksum list is not signed); nothing was installed"
      printf '%s\n' "$SIGNERS" | tr '|' '\n' > "$tmp/allowed_signers"
      ssh-keygen -Y verify -f "$tmp/allowed_signers" -I "$SIGN_NAMESPACE" -n "$SIGN_NAMESPACE" \
        -s "$tmp/SHA256SUMS.sig" < "$tmp/SHA256SUMS" >/dev/null 2>&1 \
        || die "the checksum list is not signed by the $PRODUCT release key; nothing was installed"
      say "Signature checked."
    else
      [ "$require" = 1 ] && die "ENCRYP_REQUIRE_SIGNATURE=1, but ssh-keygen is not installed"
      say "note: ssh-keygen is not installed, so only the checksum is checked, not the signature."
    fi ;;
esac

curl -fsSL "$BASE/$file" -o "$tmp/$file" || die "cannot download $BASE/$file"

want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "$file is not in the published checksum list"
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tmp/$file" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then got=$(shasum -a 256 "$tmp/$file" | awk '{print $1}')
else die "sha256sum or shasum is needed to check the download"; fi
[ "$want" = "$got" ] || die "the download does not match its checksum; nothing was installed"

tar -xzf "$tmp/$file" -C "$tmp" || die "cannot unpack the download"
mkdir -p "$DEST" || die "cannot create $DEST"
for c in $BINARIES; do
  [ -f "$tmp/$c" ] || die "the archive has no $c"
  cp "$tmp/$c" "$DEST/$c.new" && chmod 755 "$DEST/$c.new" && mv -f "$DEST/$c.new" "$DEST/$c" || die "cannot write $DEST/$c"
done
# File names are case-sensitive here, so the capitalised names are links. On a
# case-insensitive disk the name already exists and nothing is added.
main=${BINARIES%% *}
for alias in $ALIASES; do
  [ -e "$DEST/$alias" ] || [ -L "$DEST/$alias" ] || ln -s "$main" "$DEST/$alias"
done

say "Installed to $DEST"
case ":$PATH:" in
  *":$DEST:"*) say "Type: encrypp (or encrp)"; exit 0 ;;
esac

# Not on the PATH yet. Put the line into the start-up file of the shell in use, once,
# for terminals opened from now on (ENCRYP_NO_PATH=1 leaves every file alone).
line='export PATH="'$DEST':$PATH"'
rc=
if [ "${ENCRYP_NO_PATH:-0}" != 1 ]; then
  case ${SHELL:-} in
    */zsh) rc=$HOME/.zshrc ;;
    */bash) if [ "$os" = darwin ]; then rc=$HOME/.bash_profile; else rc=$HOME/.bashrc; fi ;;
    */fish) rc= ;;
    *) rc=$HOME/.profile ;;
  esac
fi
if [ -n "$rc" ]; then
  grep -Fqs "$line" "$rc" 2>/dev/null || printf '\n# Added by the %s installer\n%s\n' "$PRODUCT" "$line" >> "$rc" || rc=
fi
if [ -n "$rc" ]; then say "$DEST is in your PATH setting in $rc, used by terminals you open from now on."
else say "Add $DEST to your PATH, for example in your shell's start-up file."; fi
say "To use it in this terminal now, run:"
say "  $line"
say "then type encrypp (or encrp)."
