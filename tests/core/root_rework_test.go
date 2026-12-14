package core_test

import (
	"os"
	"path/filepath"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

// These files are scanner input only. The test reads them and never builds or
// executes their contents. Each positive has a nearby setup or lookalike case.
func TestRootCauseReworkSamples(t *testing.T) {
	files := map[string]string{}
	for name, src := range map[string]string{
		"Operations.java": "Operations.java.txt",
		"operations.go":   "operations.go.txt",
		"operations.sh":   "operations.sh.txt",
		"operations.tf":   "operations.tf.txt",
	} {
		b, err := os.ReadFile(filepath.Join("testdata", "root_rework", src))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(b)
	}
	res := resolveScan(t, resolveTree(t, files), scan.Options{NoSignals: true})
	check := func(file string, line int, role, triage string) {
		t.Helper()
		for _, f := range resolveAt(res, file, line) {
			if f.Role == role && f.Triage == triage {
				return
			}
		}
		t.Errorf("%s:%d: missing role=%s triage=%s; got %+v", file, line, role, triage, resolveAt(res, file, line))
	}
	absent := func(file string, line int) {
		t.Helper()
		if got := resolveAt(res, file, line); len(got) != 0 {
			t.Errorf("%s:%d: setup or serialization reported as operation: %+v", file, line, got)
		}
	}

	// Already passed operations must remain visible.
	check("Operations.java", 16, "kdf", finding.TriageReview)   // Argon2
	check("operations.go", 8, "encrypt", finding.TriageReview)  // RSA key use
	check("operations.sh", 2, "hash", finding.TriageBackground) // incidental digest

	// Previously escaped effects and structured files.
	check("Operations.java", 11, "unknown", finding.TriageReview) // SecretKeyFactory's configured effect
	check("Operations.java", 13, "rng", finding.TriageReview)     // salt bytes
	check("operations.go", 10, "sign", finding.TriageReview)      // certificate signing
	check("operations.sh", 3, "verify", finding.TriageReview)     // SSH OTP check
	check("operations.sh", 6, "verify", finding.TriageReview)     // variable executable path
	check("operations.sh", 7, "unknown", finding.TriageReview)    // role-dependent credential
	check("operations.tf", 2, "unknown", finding.TriageReview)    // Terraform key resource

	// Parameter construction, serialization, and prose are not operations.
	absent("Operations.java", 10) // PBEKeySpec
	absent("Operations.java", 14) // OAEPParameterSpec
	absent("operations.go", 9)    // MarshalECPrivateKey
	for line := 11; line <= 15; line++ {
		absent("operations.go", line) // x509 parsing and serialization
	}
	absent("operations.sh", 4) // quoted prose
	absent("operations.sh", 8) // similarly named endpoint
	absent("operations.tf", 1) // commented resource
	absent("operations.tf", 5) // output block
	for _, cf := range res.Document.CoverageFiles {
		if cf.File == "operations.tf" {
			if cf.Status != "partial" || cf.Reason != scan.SkipHCLLimited {
				t.Errorf("HCL coverage = %s/%s, want partial/%s", cf.Status, cf.Reason, scan.SkipHCLLimited)
			}
			return
		}
	}
	t.Error("missing HCL coverage record")
}
