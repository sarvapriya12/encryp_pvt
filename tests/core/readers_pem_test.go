package core_test

import (
	"context"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestPemreaderCorpus(t *testing.T) { creaderCorpus(t, "pem", "pem", pem.Reader{}) }

func TestPemreaderFacts(t *testing.T) {
	root := os.Getenv("ENCRYP_TEST_REPOS")
	if root == "" {
		root = filepath.Join("..", "..", "_workspace", "test_repos")
	}
	root = filepath.Join(root, "pem")
	rows := []struct{ file, typ, bits, curve, oid string }{
		{"rsa1024_private.pem", "RSA", "1024", "", ""},
		{"rsa2048_public.pem", "RSA", "2048", "", ""},
		{"ec_p256_private.pem", "ECDSA", "256", "P-256", ""},
		{"ed25519_private.pem", "Ed25519", "256", "", ""},
		{"cert_ecdsa_sha256.pem", "ECDSA", "256", "P-256", "1.2.840.10045.4.3.2"},
		{"cert_rsa2048_sha256.pem", "RSA", "2048", "", "1.2.840.113549.1.1.11"},
		{"cert_rsa1024_sha1.pem", "RSA", "1024", "", "1.2.840.113549.1.1.5"},
	}
	for _, row := range rows {
		b, err := os.ReadFile(filepath.Join(root, row.file))
		if err != nil {
			t.Skipf("PEM corpus missing at %s", root)
		}
		obs, err := pem.Reader{}.Read(context.Background(), observe.File{Path: row.file, Lang: "pem", Content: b})
		if err != nil {
			t.Fatal(err)
		}
		if len(obs) != 1 {
			t.Errorf("%s: got %d observations", row.file, len(obs))
			continue
		}
		facts := map[string]string{}
		for _, a := range obs[0].Args {
			facts[a.Name] = a.Value
		}
		for k, want := range map[string]string{"key_type": row.typ, "key_bits": row.bits, "curve": row.curve, "signature_oid": row.oid} {
			if want != "" && facts[k] != want {
				t.Errorf("%s %s: got %q want %q", row.file, k, facts[k], want)
			}
		}
		if row.oid != "" {
			if facts["signature_algorithm"] == "" || facts["not_before"] == "" || facts["not_after"] == "" {
				t.Errorf("%s: missing certificate facts: %+v", row.file, facts)
			}
		}
	}
}

func TestPemreaderEmptyInvalid(t *testing.T) {
	for _, src := range []string{"", "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"} {
		o, e := observe.Checked(pem.Reader{}).Read(context.Background(), observe.File{Path: "bad.pem", Lang: "pem", Content: []byte(src)})
		if e != nil || len(o) != 0 {
			t.Fatalf("observations %+v, error %v", o, e)
		}
	}
}
