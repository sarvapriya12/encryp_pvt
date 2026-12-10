package datasync_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/datasync"
	"encrypinv/internal/datasync/bundletool"
)

func moduleRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func tool(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := bundletool.Run(args, &out, &errb, func() time.Time { return testNow })
	return code, out.String(), errb.String()
}

func TestBundleToolBuildVerifyAndInstall(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := filepath.Join(dir, "primary.pem")
	backup := filepath.Join(dir, "backup.pem")
	dataDir := filepath.Join(moduleRoot(t), "data", "knowledge")

	// Keys are made here, at test time; the files live in a temp dir.
	code, out, errs := tool(t, "keygen", "-out", key, "-pub", filepath.Join(dir, "primary.pub"))
	if code != 0 || !strings.HasPrefix(out, "public key: ") {
		t.Fatalf("keygen: %d %s %s", code, out, errs)
	}
	pub := strings.TrimSpace(strings.TrimPrefix(out, "public key: "))
	if code, _, errs := tool(t, "keygen", "-out", key); code == 0 || !strings.Contains(errs, "exist") {
		t.Fatalf("keygen overwrote an existing key: %d %s", code, errs)
	}
	if code, _, _ := tool(t, "keygen", "-out", backup); code != 0 {
		t.Fatal("backup keygen failed")
	}
	if code, out2, _ := tool(t, "pubkey", "-key", key); code != 0 || strings.TrimSpace(out2) != pub {
		t.Fatalf("pubkey = %q, want %q", out2, pub)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
			t.Errorf("private key mode %v", st.Mode().Perm())
		}
	}

	dist := filepath.Join(dir, "dist")
	code, out, errs = tool(t, "build", "-data", dataDir, "-out", dist, "-version", "2026.12.1", "-key", key,
		"-backup-key", backup, "-valid-days", "30", "-min-tool", "0.1.0", "-severity", "critical", "-summary", "test build")
	if code != 0 {
		t.Fatalf("build: %d %s %s", code, out, errs)
	}
	bundle := filepath.Join(dist, "knowledge-2026.12.1.json")
	manifest := filepath.Join(dist, "manifest.json")

	if code, out, errs := tool(t, "verify", "-manifest", manifest, "-bundle", bundle, "-pub", pub, "-data", dataDir); code != 0 || !strings.Contains(out, "reproducible") {
		t.Fatalf("verify: %d %s %s", code, out, errs)
	}
	// The backup key alone verifies a dual-signed manifest.
	_, bpubOut, _ := tool(t, "pubkey", "-key", backup)
	if code, _, errs := tool(t, "verify", "-manifest", manifest, "-bundle", bundle, "-pub", strings.TrimSpace(bpubOut)); code != 0 {
		t.Fatalf("backup verify: %d %s", code, errs)
	}
	// A stranger's key does not.
	strangerPub, _ := newKey(t)
	if code, _, errs := tool(t, "verify", "-manifest", manifest, "-bundle", bundle, "-pub", hexOf(strangerPub)); code != 1 || !strings.Contains(errs, "verify failed") {
		t.Fatalf("stranger verify: %d %s", code, errs)
	}
	// A flipped byte fails.
	raw, _ := os.ReadFile(bundle)
	raw[len(raw)/2] ^= 1
	badBundle := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badBundle, raw, 0o644)
	if code, _, _ := tool(t, "verify", "-manifest", manifest, "-bundle", badBundle, "-pub", pub); code != 1 {
		t.Fatalf("tampered verify: exit %d", code)
	}
	// The manifest written by the tool is what the client accepts.
	pk, _ := datasync.ParsePublicKey(pub)
	st := newStore(t, newClock(), pk)
	rawM, _ := os.ReadFile(manifest)
	rawB, _ := os.ReadFile(bundle)
	// The tool stamps `now` (the fixed test time) and 30 days; the store clock is the same.
	res, err := st.Import(rawM, rawB)
	if err != nil || !res.Installed || res.Manifest.Severity != "critical" || res.Manifest.MinToolVersion != "0.1.0" {
		t.Fatalf("import of the tool's output: %+v, %v", res, err)
	}
	// Same input, same bundle bytes (reproducible build).
	dist2 := filepath.Join(dir, "dist2")
	if code, _, _ := tool(t, "build", "-data", dataDir, "-out", dist2, "-version", "2026.12.1", "-key", key); code != 0 {
		t.Fatal("second build failed")
	}
	raw2, _ := os.ReadFile(filepath.Join(dist2, "knowledge-2026.12.1.json"))
	if !bytes.Equal(rawB, raw2) {
		t.Fatal("two builds of the same data differ")
	}
}

func TestBundleToolRefusesBadInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")
	if code, _, _ := tool(t, "keygen", "-out", key); code != 0 {
		t.Fatal("keygen")
	}
	dataDir := filepath.Join(moduleRoot(t), "data", "knowledge")

	// A data tree that no longer matches its lock file is not packed.
	copyDir := filepath.Join(dir, "data")
	if err := copyTree(dataDir, copyDir); err != nil {
		t.Fatal(err)
	}
	sig := filepath.Join(copyDir, "signals.json")
	b, _ := os.ReadFile(sig)
	_ = os.WriteFile(sig, append(b, '\n'), 0o644)
	if code, _, errs := tool(t, "build", "-data", copyDir, "-out", filepath.Join(dir, "o"), "-version", "1.0.1", "-key", key); code != 3 || !strings.Contains(errs, "lock") {
		t.Fatalf("unlocked data: %d %s", code, errs)
	}
	for name, args := range map[string][]string{
		"no version":     {"build", "-data", dataDir, "-out", filepath.Join(dir, "o"), "-key", key},
		"bad severity":   {"build", "-data", dataDir, "-out", filepath.Join(dir, "o"), "-version", "1.0.2", "-key", key, "-severity", "urgent"},
		"bad version":    {"build", "-data", dataDir, "-out", filepath.Join(dir, "o"), "-version", "../x", "-key", key},
		"control chars":  {"build", "-data", dataDir, "-out", filepath.Join(dir, "o"), "-version", "1.0.3", "-key", key, "-summary", "a\x1b[2Jb"},
		"ten years":      {"build", "-data", dataDir, "-out", filepath.Join(dir, "o"), "-version", "1.0.4", "-key", key, "-valid-days", "3650"},
		"missing key":    {"build", "-data", dataDir, "-out", filepath.Join(dir, "o"), "-version", "1.0.5", "-key", filepath.Join(dir, "nope.pem")},
		"unknown flag":   {"build", "-bogus"},
		"unknown subcmd": {"frobnicate"},
	} {
		if code, _, _ := tool(t, args...); code == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	if code, _, _ := tool(t); code != 0 {
		t.Error("no arguments prints usage")
	}
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}

func TestPrivateKeyFormats(t *testing.T) {
	t.Parallel()
	_, sk := newKey(t)
	pemBytes, err := datasync.MarshalPrivateKeyPEM(sk)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"pem":      pemBytes,
		"seed hex": []byte(hexOfBytes(sk.Seed()) + "\n"),
		"full hex": []byte(hexOfBytes(sk)),
	} {
		got, err := datasync.ParsePrivateKey(raw)
		if err != nil || !got.Equal(sk) {
			t.Errorf("%s: %v", name, err)
		}
	}
	mismatch := append(append([]byte(nil), sk.Seed()...), make([]byte, 32)...)
	for name, raw := range map[string][]byte{"garbage": []byte("hello"), "short hex": []byte("abcd"), "inconsistent": []byte(hexOfBytes(mismatch))} {
		if _, err := datasync.ParsePrivateKey(raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// One end-to-end run of the real main package through the Go toolchain.
func TestBundleMainRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go run")
	}
	root := moduleRoot(t)
	dir := t.TempDir()
	cmd := exec.Command("go", "run", "./tools/bundle", "keygen", "-out", filepath.Join(dir, "k.pem"))
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "public key: ") {
		t.Fatalf("go run ./tools/bundle: %v\n%s", err, out)
	}
	cmd = exec.Command("go", "run", "./tools/bundle", "build", "-data", "data/knowledge", "-out", filepath.Join(dir, "dist"), "-version", "2026.12.1", "-key", filepath.Join(dir, "k.pem"))
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "dist", "manifest.json")); err != nil {
		t.Fatal(err)
	}
}
