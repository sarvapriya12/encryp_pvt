#!/bin/sh
# Installs Encrypp on Linux and macOS:
#
#   curl -fsSL https://oss.encrypp.com/install.sh | sh
#
# It downloads the archive for this computer, checks its SHA-256 against the
# published list, and installs `encrypp` (the app) and `encrypp-inv` (the
# scanner for scripts and CI) into ~/.local/bin. Then `Encrypp` opens the app.
#
# Settings by environment variable: ENCRYP_BASE_URL (where the files are),
# ENCRYP_INSTALL_DIR (where to install).
set -eu

BASE=${ENCRYP_BASE_URL:-__BASE_URL__}
DEST=${ENCRYP_INSTALL_DIR:-$HOME/.local/bin}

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

file=encrypp_${os}_${arch}.tar.gz
say "Downloading Encrypp for $os/$arch ..."
curl -fsSL "$BASE/SHA256SUMS" -o "$tmp/SHA256SUMS" || die "cannot download $BASE/SHA256SUMS"
curl -fsSL "$BASE/$file" -o "$tmp/$file" || die "cannot download $BASE/$file"

want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "$file is not in the published checksum list"
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tmp/$file" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then got=$(shasum -a 256 "$tmp/$file" | awk '{print $1}')
else die "sha256sum or shasum is needed to check the download"; fi
[ "$want" = "$got" ] || die "the download does not match its checksum; nothing was installed"

tar -xzf "$tmp/$file" -C "$tmp" || die "cannot unpack the download"
mkdir -p "$DEST" || die "cannot create $DEST"
for c in encrypp encrypp-inv; do
  [ -f "$tmp/$c" ] || die "the archive has no $c"
  cp "$tmp/$c" "$DEST/$c.new" && chmod 755 "$DEST/$c.new" && mv -f "$DEST/$c.new" "$DEST/$c" || die "cannot write $DEST/$c"
done
# File names are case-sensitive here, so the capitalised names are links. On a
# case-insensitive disk the name already exists and nothing is added.
for alias in Encrypp ENCRYPP encrp; do
  [ -e "$DEST/$alias" ] || [ -L "$DEST/$alias" ] || ln -s encrypp "$DEST/$alias"
done

say "Installed to $DEST"
case ":$PATH:" in
  *":$DEST:"*) say "Type: encrypp (or encrp)" ;;
  *) say "Add it to your PATH, then type encrypp (or encrp):"; say "  export PATH=\"$DEST:\$PATH\"" ;;
esac
