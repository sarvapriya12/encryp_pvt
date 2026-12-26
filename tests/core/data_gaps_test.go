package core_test

import (
	"context"
	"slices"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func scanDataGapTree(t *testing.T, files map[string]string) []finding.Finding {
	t.Helper()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), resolveTree(t, files), kb, scan.DefaultReaders(), scan.Options{
		Walk:      walk.Options{Git: walk.GitOff},
		NoSignals: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.Document.Findings
}

func hasDataGapFinding(fs []finding.Finding, file string, line int, alg, mode string, bits int, role string) bool {
	for _, f := range fs {
		if f.File == file && f.Line == line && f.Status == finding.StatusResolved &&
			f.Algorithm == alg && f.Mode == mode && f.KeyBits == bits && f.Role == role {
			return true
		}
	}
	return false
}

func TestDataGapsP7AliasesAndEntities(t *testing.T) {
	t.Parallel()
	fs := scanDataGapTree(t, map[string]string{
		"enc.pem": "-----BEGIN EC PRIVATE KEY-----\n" +
			"Proc-Type: 4,ENCRYPTED\n" +
			"DEK-Info: id-aes256-GCM,0815691521B6EFC33D8D8E4A00000000\n\n" +
			"iL7m48mbFSIy1Y5xbXWwPTR07ufx\n" +
			"-----END EC PRIVATE KEY-----\n",
		"neg.pem": "-----BEGIN EC PRIVATE KEY-----\n" +
			"Proc-Type: 4,ENCRYPTED\n" +
			"DEK-Info: id-aes256-FOO,0815691521B6EFC33D8D8E4A00000000\n\n" +
			"iL7m48mbFSIy1Y5xbXWwPTR07ufx\n" +
			"-----END EC PRIVATE KEY-----\n",
		"ciphers.c": "#include <openssl/evp.h>\n" +
			"void f(void) {\n" +
			"  EVP_CIPHER_fetch(NULL, \"id-aes256-GCM\", NULL);\n" +
			"  EVP_MD_fetch(NULL, \"mdc2\", NULL);\n" +
			"  EVP_MD_fetch(NULL, \"whirlpool\", NULL);\n" +
			"  EVP_MD_fetch(NULL, \"whirlpool2\", NULL);\n" +
			"}\n",
		"ssh.sh": "#!/bin/sh\n" +
			"ssh-keygen -t ssh-mldsa44-ed25519 -f k1\n" +
			"ssh-keygen -t ssh-mldsa87-p384 -f k2\n" +
			"ssh-keygen -t ssh-mldsa99-ed25519 -f k3\n" +
			"openssl dgst -mdc2 f\n" +
			"openssl dgst -whirlpool f\n",
		"Jca.java": "import java.security.MessageDigest;\n" +
			"class Jca { void f() throws Exception { MessageDigest.getInstance(\"Whirlpool\"); } }\n",
	})

	// A PEM header cipher is expanded into algorithm, mode and key size (the
	// composite-name rule), the same shape as the C EVP fetch below.
	if !hasDataGapFinding(fs, "enc.pem", 1, "AES", "GCM", 256, "encrypt") {
		t.Errorf("PEM id-aes256-GCM not resolved to AES/GCM/256: %+v", fs)
	}
	for _, f := range fs {
		if f.File == "neg.pem" && f.Status == finding.StatusResolved {
			t.Errorf("negative PEM should stay unknown, got: %+v", f)
		}
	}
	if !hasDataGapFinding(fs, "ciphers.c", 3, "AES", "GCM", 256, "encrypt") {
		t.Errorf("C id-aes256-GCM not resolved to AES/GCM/256: %+v", fs)
	}
	if !hasDataGapFinding(fs, "ciphers.c", 4, "MDC2", "", 0, "hash") {
		t.Errorf("C mdc2 not resolved to MDC2: %+v", fs)
	}
	if !hasDataGapFinding(fs, "ciphers.c", 5, "Whirlpool", "", 0, "hash") {
		t.Errorf("C whirlpool not resolved to Whirlpool: %+v", fs)
	}
	for _, f := range fs {
		if f.File == "ciphers.c" && f.Line == 6 && f.Status == finding.StatusResolved {
			t.Errorf("lookalike whirlpool2 should stay unknown, got: %+v", f)
		}
	}
	if !hasDataGapFinding(fs, "ssh.sh", 2, "ssh-mldsa44-ed25519", "", 0, "sign") {
		t.Errorf("ssh-mldsa44-ed25519 not resolved: %+v", fs)
	}
	if !hasDataGapFinding(fs, "ssh.sh", 3, "ssh-mldsa87-p384", "", 0, "sign") {
		t.Errorf("ssh-mldsa87-p384 not resolved: %+v", fs)
	}
	for _, f := range fs {
		if f.File == "ssh.sh" && f.Line == 4 && f.Status == finding.StatusResolved {
			t.Errorf("unknown ssh-mldsa99-ed25519 should not resolve: %+v", f)
		}
	}
	if !hasDataGapFinding(fs, "ssh.sh", 5, "MDC2", "", 0, "hash") {
		t.Errorf("openssl dgst -mdc2 not resolved: %+v", fs)
	}
	if !hasDataGapFinding(fs, "ssh.sh", 6, "Whirlpool", "", 0, "hash") {
		t.Errorf("openssl dgst -whirlpool not resolved: %+v", fs)
	}
	if !hasDataGapFinding(fs, "Jca.java", 2, "Whirlpool", "", 0, "hash") {
		t.Errorf("Java Whirlpool not resolved: %+v", fs)
	}

	// Verify status tags of MDC2 (legacy+broken -> weak, deprecated) and Whirlpool (legacy -> deprecated, not weak).
	for _, f := range fs {
		if f.File == "ciphers.c" && f.Line == 4 {
			if !slices.Contains(f.Flags, "weak") || !slices.Contains(f.Flags, "deprecated") {
				t.Errorf("MDC2 flags = %v, want weak and deprecated", f.Flags)
			}
		}
		if f.File == "ciphers.c" && f.Line == 5 {
			if !slices.Contains(f.Flags, "deprecated") || slices.Contains(f.Flags, "weak") {
				t.Errorf("Whirlpool flags = %v, want deprecated without weak", f.Flags)
			}
		}
	}

	// Verify PEM DER key_type resolution for SSH composite PQ keys.
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ssh-mldsa44-ed25519", "ssh-mldsa87-p384"} {
		e, ok := kb.ResolveIn("ssh", name)
		if !ok || e.Type != "signature" || !e.HasStatus("draft") || e.Quantum != "pq-safe" {
			t.Errorf("ResolveIn(ssh, %q) = %+v, %v", name, e, ok)
		}
	}
}

func TestDataGapsShellCurl(t *testing.T) {
	t.Parallel()
	fs := scanDataGapTree(t, map[string]string{
		"pos.sh": "#!/bin/sh\n" +
			"curl --tlsv1 https://example.com\n" +
			"curl --tlsv1.0 https://example.com\n" +
			"curl --tlsv1.1 https://example.com\n" +
			"curl --sslv3 https://example.com\n" +
			"curl https://example.com --tlsv1\n" +
			"curl https://example.com --tlsv1.0\n" +
			"curl https://example.com --tlsv1.1\n" +
			"curl https://example.com --sslv3\n",
		"Dockerfile": "FROM alpine:3.20\n" +
			"RUN curl --tlsv1.0 https://example.com/a.tar.gz\n" +
			"RUN curl --sslv3 https://example.com/b.tar.gz\n",
		"neg.sh": "#!/bin/sh\n" +
			"curl --tlsv1.2 https://example.com\n" +
			"curl --tlsv1.3 https://example.com\n" +
			"echo curl --tlsv1 https://example.com\n" +
			"mycurl --tlsv1 https://example.com\n",
	})

	wantPos := []struct {
		file string
		line int
		alg  string
	}{
		{"pos.sh", 2, "TLS-1.0"},
		{"pos.sh", 3, "TLS-1.0"},
		{"pos.sh", 4, "TLS-1.1"},
		{"pos.sh", 5, "SSL-3.0"},
		{"pos.sh", 6, "TLS-1.0"},
		{"pos.sh", 7, "TLS-1.0"},
		{"pos.sh", 8, "TLS-1.1"},
		{"pos.sh", 9, "SSL-3.0"},
		{"Dockerfile", 2, "TLS-1.0"},
		{"Dockerfile", 3, "SSL-3.0"},
	}
	for _, w := range wantPos {
		if !hasDataGapFinding(fs, w.file, w.line, w.alg, "", 0, "encrypt") {
			t.Errorf("%s:%d did not resolve to %s: %+v", w.file, w.line, w.alg, fs)
		}
	}
	for _, f := range fs {
		if f.File == "neg.sh" {
			t.Errorf("neg.sh produced unexpected finding: %+v", f)
		}
	}
}

func TestDataGapsEVPRSAAndRustECB(t *testing.T) {
	t.Parallel()
	fs := scanDataGapTree(t, map[string]string{
		"rsa.c": "#include <openssl/evp.h>\n" +
			"void f(void) { EVP_PKEY *k = EVP_RSA_gen(1024); }\n" +
			"void g(void) { my_EVP_RSA_gen(1024); }\n",
		"rsa.cpp": "#include <openssl/evp.h>\n" +
			"void f() { EVP_PKEY *k = EVP_RSA_gen(1024); }\n" +
			"void g() { my_EVP_RSA_gen(1024); }\n",
		"ecb.rs": "use aes::Aes128;\n" +
			"use ecb::Encryptor;\n" +
			"fn f(k: &[u8; 16]) { let _ = Encryptor::<Aes128>::new(k.into()); }\n" +
			"fn g(k: &[u8; 16]) { let _ = my::Encryptor::<Aes128>::new(k.into()); }\n",
	})

	if !hasDataGapFinding(fs, "rsa.c", 2, "RSA", "", 1024, "sign") {
		t.Errorf("C EVP_RSA_gen(1024) not resolved: %+v", fs)
	}
	if !hasDataGapFinding(fs, "rsa.cpp", 2, "RSA", "", 1024, "sign") {
		t.Errorf("C++ EVP_RSA_gen(1024) not resolved: %+v", fs)
	}
	if !hasDataGapFinding(fs, "ecb.rs", 3, "AES", "ECB", 128, "encrypt") {
		t.Errorf("Rust ecb::Encryptor::<Aes128>::new not resolved: %+v", fs)
	}
	for _, f := range fs {
		if (f.File == "rsa.c" || f.File == "rsa.cpp") && f.Line == 3 {
			t.Errorf("%s line 3 lookalike produced finding: %+v", f.File, f)
		}
		if f.File == "ecb.rs" && f.Line == 4 {
			t.Errorf("ecb.rs line 4 lookalike produced finding: %+v", f)
		}
	}
	// Ensure observe.KindCall is checked with no empty/unused imports.
	_ = observe.KindCall
}
