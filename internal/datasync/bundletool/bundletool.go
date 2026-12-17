// Package bundletool implements the maintainer's build-and-sign tool
// (tools/bundle). It reads the knowledge data tree, packs it into one bundle,
// writes the signed manifest, and can verify a bundle independently. It never
// uses the network. The signing key is read from a file whose path is given on
// the command line: the real key is never in the repository, and tests make
// throwaway keys.
package bundletool

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/datasync"
)

const usage = `Usage: bundle <command> [flags]

  keygen  -out <private.pem> [-pub <public.txt>]
          make an Ed25519 key pair (do this on the offline machine; the file is created
          with mode 0600 and never overwritten)
  pubkey  -key <private.pem>
          print the public key as hex, for internal/datasync/config.json
  build   -data <dir> -out <dir> -version <V> -key <private.pem> [flags]
          validate the data tree, pack it, and write <out>/knowledge-<V>.json and <out>/manifest.json
          -backup-key <private.pem>   co-sign with a second key
          -issued <RFC3339>           default: now
          -valid-days <n>             default 90 (the verifier accepts at most 400)
          -expires <RFC3339>          instead of -valid-days
          -min-tool <V>               oldest tool version that may use the data
          -severity normal|critical   default normal
          -summary <text>             one line shown in update notices (plain text, 500 characters)
          -schema <n>                 default: the schema this tool reads
  verify        -manifest <file> -bundle <file> -pub <hex> [-pub <hex>] [-data <dir>]
                check signature, hash, size, layout and data; with -data also rebuild the bundle
                from the tree and compare (reproducibility)
  export-public -tiers <file> -out <dir> [-data <dir>]
                export a validated public-tier subset of the knowledge tree and lock it

The bundle holds JSON data only. Proof models are never put in a bundle.`

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// Run executes the tool and returns an exit code: 0 ok, 1 a verification
// failed, 2 usage error, 3 other failure.
func Run(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	if now == nil {
		now = time.Now
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	var err error
	switch args[0] {
	case "keygen":
		err = keygen(args[1:], stdout)
	case "pubkey":
		err = pubkey(args[1:], stdout)
	case "build":
		err = build(args[1:], stdout, now)
	case "verify":
		err = verify(args[1:], stdout, now)
	case "export-public":
		err = exportPublic(args[1:], stdout)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n%s\n", args[0], usage)
		return 2
	}
	var ue *usageErr
	var ve *verifyErr
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "error: %s\n", ue.msg)
		return 2
	case errors.As(err, &ve):
		fmt.Fprintf(stderr, "verify failed: %s\n", ve.msg)
		return 1
	default:
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 3
	}
}

type usageErr struct{ msg string }

func (e *usageErr) Error() string { return e.msg }

type verifyErr struct{ msg string }

func (e *verifyErr) Error() string { return e.msg }

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &usageErr{err.Error()}
	}
	if fs.NArg() > 0 {
		return &usageErr{fmt.Sprintf("unexpected argument %q", fs.Arg(0))}
	}
	return nil
}

func keygen(args []string, stdout io.Writer) error {
	fs := newFlags("keygen")
	out := fs.String("out", "", "private key file to create")
	pub := fs.String("pub", "", "file to write the hex public key to")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return &usageErr{"keygen needs -out <private.pem>"}
	}
	_, sk, err := datasync.GenerateKey()
	if err != nil {
		return err
	}
	pemBytes, err := datasync.MarshalPrivateKeyPEM(sk)
	if err != nil {
		return err
	}
	if err := writeNew(*out, pemBytes, 0o600); err != nil {
		return err
	}
	hexPub := datasync.PublicKeyHex(sk)
	if *pub != "" {
		if err := writeNew(*pub, []byte(hexPub+"\n"), 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "public key: %s\n", hexPub)
	return nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err // includes "file exists": a key is never overwritten
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := datasync.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

func pubkey(args []string, stdout io.Writer) error {
	fs := newFlags("pubkey")
	key := fs.String("key", "", "private key file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *key == "" {
		return &usageErr{"pubkey needs -key <private.pem>"}
	}
	k, err := readKey(*key)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, datasync.PublicKeyHex(k))
	return nil
}

func build(args []string, stdout io.Writer, now func() time.Time) error {
	fs := newFlags("build")
	dataDir := fs.String("data", "", "knowledge data directory")
	outDir := fs.String("out", "", "output directory")
	version := fs.String("version", "", "data version, dotted integers (2026.12.1)")
	keyPath := fs.String("key", "", "signing key file")
	backupPath := fs.String("backup-key", "", "second signing key file")
	label := fs.String("key-label", "primary", "label of -key in the manifest")
	backupLabel := fs.String("backup-label", "backup", "label of -backup-key")
	issued := fs.String("issued", "", "issue time, RFC 3339 (default now)")
	validDays := fs.Int("valid-days", 90, "days until the manifest expires")
	expires := fs.String("expires", "", "expiry time, RFC 3339 (instead of -valid-days)")
	minTool := fs.String("min-tool", "", "minimum tool version")
	severity := fs.String("severity", datasync.SeverityNormal, "normal or critical")
	summary := fs.String("summary", "", "one-line change summary")
	schema := fs.Int("schema", knowledge.SchemaVersion, "knowledge schema version of the data")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *dataDir == "" || *outDir == "" || *version == "" || *keyPath == "" {
		return &usageErr{"build needs -data, -out, -version and -key"}
	}
	issuedAt := now()
	if *issued != "" {
		t, err := time.Parse(time.RFC3339, *issued)
		if err != nil {
			return &usageErr{"-issued: " + err.Error()}
		}
		issuedAt = t
	}
	expiresAt := issuedAt.Add(time.Duration(*validDays) * 24 * time.Hour)
	if *expires != "" {
		t, err := time.Parse(time.RFC3339, *expires)
		if err != nil {
			return &usageErr{"-expires: " + err.Error()}
		}
		expiresAt = t
	}
	signers := []datasync.Signer{}
	sk, err := readKey(*keyPath)
	if err != nil {
		return err
	}
	signers = append(signers, datasync.Signer{Label: *label, Key: sk})
	if *backupPath != "" {
		bk, err := readKey(*backupPath)
		if err != nil {
			return err
		}
		signers = append(signers, datasync.Signer{Label: *backupLabel, Key: bk})
	}
	bundle, err := datasync.BuildBundle(os.DirFS(*dataDir))
	if err != nil {
		return err
	}
	name := "knowledge-" + *version + ".json"
	m := datasync.Manifest{
		Version: *version, IssuedAt: issuedAt, ExpiresAt: expiresAt, SchemaVersion: *schema,
		MinToolVersion: *minTool, Severity: *severity, Summary: *summary,
		Bundle: datasync.BundleRef{Name: name, SHA256: datasync.BundleHash(bundle), Size: int64(len(bundle))},
	}
	env, err := datasync.SignManifest(m, signers...)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*outDir, name), bundle, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*outDir, datasync.ManifestFile), env, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "bundle:   %s (%d bytes, sha256 %s)\nmanifest: %s (version %s, expires %s)\n",
		filepath.Join(*outDir, name), len(bundle), m.Bundle.SHA256,
		filepath.Join(*outDir, datasync.ManifestFile), m.Version, expiresAt.UTC().Format(time.RFC3339))
	return nil
}

func verify(args []string, stdout io.Writer, now func() time.Time) error {
	fs := newFlags("verify")
	manifestPath := fs.String("manifest", "", "signed manifest file")
	bundlePath := fs.String("bundle", "", "bundle file")
	dataDir := fs.String("data", "", "rebuild the bundle from this tree and compare")
	var pubs multiFlag
	fs.Var(&pubs, "pub", "hex public key (repeatable)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *manifestPath == "" || *bundlePath == "" || len(pubs) == 0 {
		return &usageErr{"verify needs -manifest, -bundle and at least one -pub"}
	}
	var keys []ed25519.PublicKey
	for _, h := range pubs {
		k, err := datasync.ParsePublicKey(h)
		if err != nil {
			return &usageErr{err.Error()}
		}
		keys = append(keys, k)
	}
	rawM, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	rawB, err := os.ReadFile(*bundlePath)
	if err != nil {
		return err
	}
	m, err := datasync.VerifyManifest(rawM, datasync.Policy{Keys: keys, Now: now(), SchemaVersion: knowledge.SchemaVersion, AllowExpired: true})
	if err != nil {
		return &verifyErr{err.Error()}
	}
	if err := datasync.VerifyBundle(m, rawB); err != nil {
		return &verifyErr{err.Error()}
	}
	files, err := datasync.UnpackBundle(rawB)
	if err != nil {
		return &verifyErr{err.Error()}
	}
	if err := datasync.ValidateData(files); err != nil {
		return &verifyErr{err.Error()}
	}
	if *dataDir != "" {
		rebuilt, err := datasync.BuildBundle(os.DirFS(*dataDir))
		if err != nil {
			return err
		}
		if datasync.BundleHash(rebuilt) != m.Bundle.SHA256 {
			return &verifyErr{"the bundle rebuilt from " + *dataDir + " differs from the signed one"}
		}
		fmt.Fprintln(stdout, "reproducible: the bundle rebuilt from the data tree is byte-identical")
	}
	fmt.Fprintf(stdout, "ok: version %s, signature, size, SHA-256, layout and data validated\n", m.Version)
	if !now().Before(m.ExpiresAt) {
		fmt.Fprintf(stdout, "note: the manifest expired %s\n", m.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}
