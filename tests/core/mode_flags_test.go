package core_test

import (
	"slices"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

// The "ECB" in the JCA string "RSA/ECB/PKCS1Padding" is a naming convention.
// It must not make an RSA finding weak or Grover-reduced; a real block cipher
// in ECB mode stays weak.
func TestModeFlagsOnlyForBlockCiphers(t *testing.T) {
	t.Parallel()
	src := "import javax.crypto.Cipher;\nclass T { void f() throws Exception {\n" +
		"Cipher.getInstance(\"RSA/ECB/PKCS1Padding\");\n" +
		"Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-384AndMGF1Padding\");\n" +
		"Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n} }\n"
	res := resolveScan(t, resolveTree(t, map[string]string{"T.java": src}), scan.Options{NoSignals: true})
	byLine := map[int][]string{}
	algs := map[int]string{}
	for _, line := range []int{3, 4, 5} {
		for _, f := range resolveAt(res, "T.java", line) {
			if f.Kind == finding.KindOperation {
				byLine[line] = f.Flags
				algs[line] = f.Algorithm
			}
		}
	}
	for _, line := range []int{3, 4} {
		if algs[line] != "RSA" {
			t.Fatalf("line %d: want RSA, got %q", line, algs[line])
		}
		if slices.Contains(byLine[line], "weak") {
			t.Errorf("line %d: RSA with a JCA ECB token must not be weak, flags %v", line, byLine[line])
		}
		// Line 3 names no hash, so nothing can reduce it under Grover. Line 4
		// names SHA-384, a real component whose own flag is legitimate.
		if line == 3 && slices.Contains(byLine[line], "grover-reduced") {
			t.Errorf("line 3: RSA/ECB/PKCS1Padding must not be grover-reduced, flags %v", byLine[line])
		}
		if !slices.Contains(byLine[line], "quantum-vulnerable") {
			t.Errorf("line %d: RSA must stay quantum-vulnerable, flags %v", line, byLine[line])
		}
	}
	if !slices.Contains(byLine[5], "weak") {
		t.Errorf("line 5: AES/ECB must stay weak, flags %v", byLine[5])
	}
}
