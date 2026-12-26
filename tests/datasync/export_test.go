package datasync_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/datasync"
)

func TestExportPublicRealKnowledge(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	tiers := filepath.Join(root, "tools", "bundle", "tiers", "public.json")
	dataDir := filepath.Join(root, "data", "knowledge")
	out1 := filepath.Join(t.TempDir(), "pub1")
	out2 := filepath.Join(t.TempDir(), "pub2")

	code, stdout, stderr := tool(t, "export-public", "--tiers", tiers, "--out", out1, "--data", dataDir)
	if code != 0 {
		t.Fatalf("export-public failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{"entities:", "bindings:", "policy_rules:", "signals:", "namespaces:", "constructions:"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in export output:\n%s", want, stdout)
		}
	}

	outFS := os.DirFS(out1)
	kb, err := knowledge.Load(outFS)
	if err != nil {
		t.Fatalf("knowledge.Load(exported): %v", err)
	}
	rep := knowledge.Check(outFS, knowledge.CheckOptions{})
	if !rep.OK() {
		t.Fatalf("knowledge.Check(exported) problems: %v", rep.Problems)
	}
	if len(rep.Profiles) != 1 || rep.Profiles[0] != "nist" {
		t.Fatalf("profiles = %v, want only [nist]", rep.Profiles)
	}
	if _, err := os.Stat(filepath.Join(out1, "policies", "bsi.json")); !os.IsNotExist(err) {
		t.Fatalf("non-NIST policy file should not exist")
	}
	if kb.Len() >= 100 || len(kb.Bindings()) >= 200 {
		t.Fatalf("exported subset unexpectedly large: entities=%d bindings=%d", kb.Len(), len(kb.Bindings()))
	}

	// Deterministic output: second export matches lock hashes identically.
	if code2, _, err2 := tool(t, "export-public", "--tiers", tiers, "--out", out2, "--data", dataDir); code2 != 0 {
		t.Fatalf("second export failed: %d %s", code2, err2)
	}
	l1, err := knowledge.ReadLock(os.DirFS(out1))
	if err != nil {
		t.Fatal(err)
	}
	l2, err := knowledge.ReadLock(os.DirFS(out2))
	if err != nil {
		t.Fatal(err)
	}
	if len(l1.Files) != len(l2.Files) {
		t.Fatalf("file counts differ: %d vs %d", len(l1.Files), len(l2.Files))
	}
	for k, h := range l1.Files {
		if l2.Files[k] != h {
			t.Errorf("hash mismatch for %s: %s vs %s", k, h, l2.Files[k])
		}
	}

	// Can be packaged into a signed bundle and imported into datasync.Store.
	key := filepath.Join(t.TempDir(), "k.pem")
	codeK, outK, errK := tool(t, "keygen", "-out", key)
	if codeK != 0 {
		t.Fatalf("keygen: %d %s", codeK, errK)
	}
	pubHex := strings.TrimSpace(strings.TrimPrefix(outK, "public key: "))
	dist := filepath.Join(t.TempDir(), "dist")
	if codeB, _, errB := tool(t, "build", "-data", out1, "-out", dist, "-version", "2026.12.5", "-key", key); codeB != 0 {
		t.Fatalf("build exported public tier: %d %s", codeB, errB)
	}
	pk, err := datasync.ParsePublicKey(pubHex)
	if err != nil {
		t.Fatal(err)
	}
	st := newStore(t, newClock(), pk)
	rawM, _ := os.ReadFile(filepath.Join(dist, "manifest.json"))
	rawB, _ := os.ReadFile(filepath.Join(dist, "knowledge-2026.12.5.json"))
	if res, err := st.Import(rawM, rawB); err != nil || !res.Installed {
		t.Fatalf("import public bundle: res=%+v err=%v", res, err)
	}
}

func TestExportPublicClosureAndErrors(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	dataDir := filepath.Join(root, "data", "knowledge")

	// Usage error when required flags are missing.
	if code, _, _ := tool(t, "export-public"); code != 2 {
		t.Fatalf("missing flags: code=%d, want 2", code)
	}

	// Unknown ID in tier spec fails.
	badTiers := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badTiers, []byte(`{"schema_version":1,"entities":["NO_SUCH_ENTITY"],"bindings":[],"policy_rules":[],"signals":[],"namespaces":[],"constructions":[],"param_specs":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := tool(t, "export-public", "--tiers", badTiers, "--out", t.TempDir(), "--data", dataDir); code == 0 || !strings.Contains(errs, "NO_SUCH_ENTITY") {
		t.Fatalf("unknown entity id: code=%d errs=%q", code, errs)
	}

	// Minimal tier: AES-GCM alone pulls in AES, GCM (composition parts) and leaves out unrelated relations (e.g. MD2 -> SHA-256).
	minTiers := filepath.Join(t.TempDir(), "min.json")
	if err := os.WriteFile(minTiers, []byte(`{"schema_version":1,"entities":["AES-GCM","DES"],"bindings":[],"policy_rules":[],"signals":[],"namespaces":[],"constructions":[],"param_specs":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	outMin := filepath.Join(t.TempDir(), "out")
	code, _, errs := tool(t, "export-public", "--tiers", minTiers, "--out", outMin, "--data", dataDir)
	if code != 0 {
		t.Fatalf("minimal export failed: %d %s", code, errs)
	}
	kb, err := knowledge.Load(os.DirFS(outMin))
	if err != nil {
		t.Fatal(err)
	}
	// AES and GCM added via composition parts; AES-256 added via DES replacement target.
	for _, wantID := range []string{"AES-GCM", "AES", "GCM", "DES", "AES-256"} {
		if _, ok := kb.Entity(wantID); !ok {
			t.Errorf("expected closure entity %q to be kept", wantID)
		}
	}
	// Unkept entities and their relations are dropped.
	for _, dropID := range []string{"MD2", "SHA-256", "AES-ECB"} {
		if _, ok := kb.Entity(dropID); ok {
			t.Errorf("did not expect %q to be kept", dropID)
		}
	}
	if got := kb.ReplacedBy("DES", "encrypt"); len(got) != 1 || got[0] != "AES-256" {
		t.Errorf("DES replacement = %v, want [AES-256]", got)
	}
}
