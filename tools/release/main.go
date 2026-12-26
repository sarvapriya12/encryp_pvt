// Command release builds the downloadable files the install scripts fetch:
// one archive per platform holding both commands (encrypp, encrypp-inv), plus
// SHA256SUMS and VERSION. Upload the whole output folder to the download host.
//
//	go run ./tools/release -version 0.1.0 -base-url https://get.example.com -out dist
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"encrypinv/internal/datasync"
	"encrypinv/internal/selfupdate"
)

type target struct{ goos, goarch string }

var targets = []target{
	{"windows", "amd64"}, {"windows", "arm64"},
	{"linux", "amd64"}, {"linux", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
}

// commands are the two programs in every archive: the app and the scanner CLI.
var commands = []struct{ name, pkg string }{{"encrypp", "./cmd/encrypp"}, {"encrypp-inv", "."}}

func main() {
	version := flag.String("version", "dev", "version stamped into the binaries")
	out := flag.String("out", "dist", "output folder")
	only := flag.String("only", "", "build one platform, for example windows/amd64")
	base := flag.String("base-url", "", "download host written into the install scripts")
	keyPath := flag.String("key", "", "signing key file: also writes the signed release.json the app updates from")
	backupPath := flag.String("backup-key", "", "second signing key file")
	validDays := flag.Int("valid-days", defaultValidDays, "days release.json stays valid")
	summary := flag.String("summary", "", "one line shown to users when the app updates")
	optional := flag.Bool("optional", false, "let users skip this update (default: the app requires it)")
	flag.Parse()
	signers, err := signerLines(datasync.ReleaseNamespace, *keyPath, *backupPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
	if err := run(*version, *out, *only, *base, signers); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
	if *keyPath == "" {
		return
	}
	if *only != "" {
		fmt.Fprintln(os.Stderr, "release: -key needs a full build (all platforms); release.json lists every archive")
		os.Exit(1)
	}
	if err := writeRelease(*out, *version, *summary, !*optional, *validDays, *keyPath, *backupPath); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
	if err := signSums(*out, *keyPath); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

// signSums signs the checksum list with the primary key, so the installers can
// check it (SHA256SUMS.sig). The backup key is only listed as a trusted signer.
func signSums(out, keyPath string) error {
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	key, err := datasync.ParsePrivateKey(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", keyPath, err)
	}
	if err := datasync.SignSums(out, datasync.ReleaseNamespace, key); err != nil {
		return err
	}
	fmt.Println("signed", datasync.SumsSigFile)
	return nil
}

// defaultValidDays is how long release.json stays valid. A signed file that
// never expired would let a server keep an old release up for ever.
const defaultValidDays = 90

// writeRelease signs release.json: the version and, for each platform, the
// archive's name, SHA-256 and size, read from the files just built.
func writeRelease(out, version, summary string, required bool, validDays int, keyPath, backupPath string) error {
	var signers []datasync.Signer
	for _, k := range []struct{ label, path string }{{"primary", keyPath}, {"backup", backupPath}} {
		if k.path == "" {
			continue
		}
		raw, err := os.ReadFile(k.path)
		if err != nil {
			return err
		}
		key, err := datasync.ParsePrivateKey(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", k.path, err)
		}
		signers = append(signers, datasync.Signer{Label: k.label, Key: key})
	}
	rel := selfupdate.Release{Version: version, Required: required, Summary: summary, IssuedAt: time.Now(), ExpiresAt: time.Now().AddDate(0, 0, validDays)}
	for _, t := range targets {
		name := selfupdate.AssetName(t.goos, t.goarch)
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			return err
		}
		rel.Assets = append(rel.Assets, selfupdate.Asset{OS: t.goos, Arch: t.goarch, Name: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(b)), Size: int64(len(b))})
	}
	signed, err := selfupdate.Sign(rel, signers...)
	if err != nil {
		return err
	}
	fmt.Println("signed", selfupdate.ReleaseFile, "for version", version)
	return os.WriteFile(filepath.Join(out, selfupdate.ReleaseFile), signed, 0o644)
}

func run(version, out, only, base, signers string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	sums := map[string]string{}
	if only != "" { // a partial build keeps the other platforms' entries
		old, _ := os.ReadFile(filepath.Join(out, "SHA256SUMS"))
		for _, l := range strings.Split(string(old), "\n") {
			if f := strings.Fields(l); len(f) == 2 {
				sums[f[1]] = f[0]
			}
		}
	}
	for _, t := range targets {
		if only != "" && only != t.goos+"/"+t.goarch {
			continue
		}
		files := map[string][]byte{}
		for _, c := range commands {
			name := c.name
			if t.goos == "windows" {
				name += ".exe"
			}
			b, err := build(c.pkg, t, version)
			if err != nil {
				return fmt.Errorf("%s for %s/%s: %w", c.name, t.goos, t.goarch, err)
			}
			files[name] = b
		}
		archive, data, err := pack(t, files)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, archive), data, 0o644); err != nil {
			return err
		}
		sums[archive] = fmt.Sprintf("%x", sha256.Sum256(data))
		fmt.Println("built", archive)
	}
	names := make([]string, 0, len(sums))
	for n := range sums {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s  %s\n", sums[n], n)
	}
	if err := os.WriteFile(filepath.Join(out, "SHA256SUMS"), []byte(b.String()), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "VERSION"), []byte(version+"\n"), 0o644); err != nil {
		return err
	}
	return writeInstallers(out, base, signers)
}

// signerLines turns the signing key files into the allowed-signers list the
// installers use to check SHA256SUMS.sig: one "namespace namespaces=... key"
// entry per key, joined with "|" so it fits on one line of an installer. The
// public halves come from the private key files; nothing secret is written.
// It returns "" when no key was given (a developer build: the installer then
// says it has no signer list).
func signerLines(namespace, keyPath, backupPath string) (string, error) {
	var pubs []ed25519.PublicKey
	for _, p := range []string{keyPath, backupPath} {
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		key, err := datasync.ParsePrivateKey(raw)
		if err != nil {
			return "", fmt.Errorf("%s: %w", p, err)
		}
		pubs = append(pubs, key.Public().(ed25519.PublicKey))
	}
	if len(pubs) == 0 {
		return "", nil
	}
	return strings.ReplaceAll(strings.TrimSpace(datasync.AllowedSigners(namespace, pubs)), "\n", "|"), nil
}

// writeInstallers copies the install scripts next to the archives with the
// download host and the signer list filled in, so one folder is everything the
// host serves.
func writeInstallers(out, base, signers string) error {
	for _, n := range []string{"install.sh", "install.ps1"} {
		b, err := os.ReadFile(filepath.Join("scripts", n))
		if err != nil {
			return err
		}
		if base != "" {
			b = bytes.ReplaceAll(b, []byte("__BASE_URL__"), []byte(strings.TrimRight(base, "/")))
		}
		if signers != "" {
			b = bytes.ReplaceAll(b, []byte("__SIGNERS__"), []byte(signers))
		}
		if err := os.WriteFile(filepath.Join(out, n), b, 0o755); err != nil {
			return err
		}
	}
	for _, n := range []string{"LICENSE", "PRIVACY.md", "THIRD_PARTY_NOTICES.md"} { // the notices the page links to
		b, err := os.ReadFile(n)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, n), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// build compiles one command for one platform into memory.
func build(pkg string, t target, version string) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "encrypp-release")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	exe := filepath.Join(tmp, "bin")
	cmd := exec.Command("go", "build", "-trimpath", "-tags", "gotreesitter_no_copyleft",
		"-ldflags", "-s -w -X main.version="+version, "-o", exe, pkg)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.goos, "GOARCH="+t.goarch)
	if o, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%v\n%s", err, o)
	}
	return os.ReadFile(exe)
}

// pack makes encrypp_<os>_<arch>.zip for Windows and .tar.gz elsewhere.
func pack(t target, files map[string][]byte) (string, []byte, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	if t.goos == "windows" {
		zw := zip.NewWriter(&buf)
		for _, n := range names {
			w, err := zw.Create(n)
			if err != nil {
				return "", nil, err
			}
			if _, err := w.Write(files[n]); err != nil {
				return "", nil, err
			}
		}
		if err := zw.Close(); err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("encrypp_%s_%s.zip", t.goos, t.goarch), buf.Bytes(), nil
	}
	gz, tw := gzip.NewWriter(&buf), (*tar.Writer)(nil)
	tw = tar.NewWriter(gz)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(files[n]))}); err != nil {
			return "", nil, err
		}
		if _, err := tw.Write(files[n]); err != nil {
			return "", nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return "", nil, err
	}
	if err := gz.Close(); err != nil {
		return "", nil, err
	}
	return fmt.Sprintf("encrypp_%s_%s.tar.gz", t.goos, t.goarch), buf.Bytes(), nil
}
