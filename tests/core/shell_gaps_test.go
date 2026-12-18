package core_test

import (
	"context"
	"testing"
	"testing/fstest"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func scanShellGapTree(t *testing.T, files map[string]string) []finding.Finding {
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

func hasShellGapFinding(fs []finding.Finding, file string, line int, alg, mode string, bits int, role string) bool {
	for _, f := range fs {
		if f.File == file && f.Line == line && f.Status == finding.StatusResolved &&
			f.Algorithm == alg && f.Mode == mode && f.KeyBits == bits && f.Role == role {
			return true
		}
	}
	return false
}

func hasShellGapUnknown(fs []finding.Finding, file string, line int) bool {
	for _, f := range fs {
		if f.File == file && f.Line == line && f.Status == finding.StatusUnknown {
			return true
		}
	}
	return false
}

func TestShellGapsCurlShortFlags(t *testing.T) {
	t.Parallel()
	fs := scanShellGapTree(t, map[string]string{
		"curl.sh": "#!/bin/sh\n" +
			"curl -s --tlsv1.0 https://example.com\n" +
			"curl -sS --tlsv1.1 https://example.com\n" +
			"curl -o out.txt -s --sslv3 https://example.com\n" +
			"curl -s --tlsv1.0 --sslv3 https://example.com\n" +
			"curl --tlsv1.2 https://example.com\n" +
			"curl -s --tlsv1.3 https://example.com\n",
		"Dockerfile": "FROM alpine:3.20\n" +
			"RUN curl -k --tlsv1 https://example.com/a.tar.gz\n" +
			"RUN curl -s --tlsv1.2 https://example.com/b.tar.gz\n",
	})

	want := []struct {
		file string
		line int
		alg  string
	}{
		{"curl.sh", 2, "TLS-1.0"},
		{"curl.sh", 3, "TLS-1.1"},
		{"curl.sh", 4, "SSL-3.0"},
		{"curl.sh", 5, "TLS-1.0"},
		{"curl.sh", 5, "SSL-3.0"},
		{"Dockerfile", 2, "TLS-1.0"},
	}
	for _, w := range want {
		if !hasShellGapFinding(fs, w.file, w.line, w.alg, "", 0, "encrypt") {
			t.Errorf("%s:%d missing %s finding; got %+v", w.file, w.line, w.alg, fs)
		}
	}
	for _, f := range fs {
		if (f.File == "curl.sh" && (f.Line == 6 || f.Line == 7)) || (f.File == "Dockerfile" && f.Line == 3) {
			t.Errorf("modern curl TLS must not be flagged: %+v", f)
		}
	}
}

func TestShellGapsGPGAndKeytool(t *testing.T) {
	t.Parallel()
	fs := scanShellGapTree(t, map[string]string{
		"gpg.sh": "#!/bin/sh\n" +
			"gpg --cipher-algo cast5 -c secret.txt\n" +
			"gpg --cipher-algo=idea -c secret.txt\n" +
			"gpg -c --cipher-algo 3des secret.txt\n" +
			"gpg --cipher-algo=aes256 -c secret.txt\n" +
			"gpg --digest-algo sha1 -s secret.txt\n" +
			"gpg --digest-algo=md5 -s secret.txt\n" +
			"gpg --digest-algo ripemd160 -s secret.txt\n" +
			"gpg --s2k-cipher-algo cast5 -c secret.txt\n" +
			"gpg --s2k-digest-algo=sha1 -c secret.txt\n" +
			"gpg --personal-cipher-preferences \"aes256 cast5\" -c secret.txt\n" +
			"gpg --personal-cipher-preferences=3des,idea -c secret.txt\n" +
			"gpg -c --cipher-algo=cast5 --digest-algo=md5 --s2k-cipher-algo 3des --s2k-digest-algo sha1 secret.txt\n" +
			"gpg --cipher-algo bogus_alg -c secret.txt\n" +
			"gpg --decrypt secret.txt.gpg\n" +
			"gpg --dearmor\n" +
			"echo \"gpg --cipher-algo cast5 -c secret.txt\"\n",
		"keytool.sh": "#!/bin/sh\n" +
			"keytool -genkeypair -keyalg RSA -keysize 1024 -alias k -keystore ks.jks\n" +
			"keytool -genkey -keyalg RSA -keysize 1024\n" +
			"keytool -genkeypair -keysize 1024 -keyalg RSA\n" +
			"keytool -genkeypair -keyalg UnknownAlg -keysize 1024\n" +
			"keytool -list -keystore ks.jks\n" +
			"echo \"keytool -genkeypair -keyalg RSA -keysize 1024\"\n",
	})

	wantGPG := []struct {
		line int
		alg  string
		bits int
		role string
	}{
		{2, "CAST5", 0, "encrypt"},
		{3, "IDEA", 0, "encrypt"},
		{4, "3DES", 0, "encrypt"},
		{5, "AES", 256, "encrypt"},
		{6, "SHA-1", 0, "hash"},
		{7, "MD5", 0, "hash"},
		{8, "RIPEMD-160", 0, "hash"},
		{9, "CAST5", 0, "encrypt"},
		{10, "SHA-1", 0, "hash"},
		{11, "AES", 256, "encrypt"},
		{11, "CAST5", 0, "encrypt"},
		{12, "3DES", 0, "encrypt"},
		{12, "IDEA", 0, "encrypt"},
		{13, "CAST5", 0, "encrypt"},
		{13, "MD5", 0, "hash"},
		{13, "3DES", 0, "encrypt"},
		{13, "SHA-1", 0, "hash"},
	}
	for _, w := range wantGPG {
		if !hasShellGapFinding(fs, "gpg.sh", w.line, w.alg, "", w.bits, w.role) {
			t.Errorf("gpg.sh:%d missing %s/%d (%s); got %+v", w.line, w.alg, w.bits, w.role, fs)
		}
	}
	if !hasShellGapUnknown(fs, "gpg.sh", 14) {
		t.Errorf("gpg.sh:14 unknown cipher should be StatusUnknown; got %+v", fs)
	}
	for _, f := range fs {
		if f.File == "gpg.sh" && f.Line >= 15 {
			t.Errorf("gpg.sh:%d should not emit finding: %+v", f.Line, f)
		}
	}

	for _, line := range []int{2, 3, 4} {
		if !hasShellGapFinding(fs, "keytool.sh", line, "RSA", "", 1024, "sign") {
			t.Errorf("keytool.sh:%d missing RSA/1024 sign; got %+v", line, fs)
		}
	}
	if !hasShellGapUnknown(fs, "keytool.sh", 5) {
		t.Errorf("keytool.sh:5 unknown keyalg should be StatusUnknown; got %+v", fs)
	}
	for _, f := range fs {
		if f.File == "keytool.sh" && f.Line >= 6 {
			t.Errorf("keytool.sh:%d should not emit finding: %+v", f.Line, f)
		}
	}
}

func TestShellGapsDesEde3Cbc(t *testing.T) {
	t.Parallel()
	fs := scanShellGapTree(t, map[string]string{
		"key.pem": "-----BEGIN RSA PRIVATE KEY-----\n" +
			"Proc-Type: 4,ENCRYPTED\n" +
			"DEK-Info: DES-EDE3-CBC,7487BB8910A3741B\n\n" +
			"iL7m48mbFSIy1Y5xbXWwPTR07ufx\n" +
			"-----END RSA PRIVATE KEY-----\n",
		"fetch.c": "#include <openssl/evp.h>\n" +
			"void f(void) {\n" +
			"  EVP_CIPHER_fetch(NULL, \"des-ede3-cbc\", NULL);\n" +
			"  EVP_CIPHER_fetch(NULL, \"des-ede3-foo\", NULL);\n" +
			"}\n",
		"enc.sh": "#!/bin/sh\n" +
			"openssl enc -des-ede3-cbc -in a -out b\n",
	})

	if !hasShellGapFinding(fs, "key.pem", 1, "3DES", "CBC", 0, "encrypt") {
		t.Errorf("key.pem DEK-Info DES-EDE3-CBC did not report 3DES + CBC: %+v", fs)
	}
	if !hasShellGapFinding(fs, "fetch.c", 3, "3DES", "CBC", 0, "encrypt") {
		t.Errorf("fetch.c des-ede3-cbc did not report 3DES + CBC: %+v", fs)
	}
	if !hasShellGapUnknown(fs, "fetch.c", 4) {
		t.Errorf("fetch.c des-ede3-foo should stay unknown: %+v", fs)
	}
	if !hasShellGapFinding(fs, "enc.sh", 2, "3DES", "CBC", 0, "encrypt") {
		t.Errorf("enc.sh openssl enc -des-ede3-cbc did not report 3DES + CBC: %+v", fs)
	}
}

func TestShellCommandOptionsValidation(t *testing.T) {
	t.Parallel()
	minimalEntity := `{
  "schema_version": 1,
  "entities": [
    {
      "id": "AES",
      "type": "block-cipher",
      "quantum": "grover-reduced",
      "sources": [{"title": "FIPS 197", "url": "https://csrc.nist.gov/pubs/fips/197/final", "accessed": "2026-12-15"}],
      "review_by": "2027-06-30"
    }
  ]
}`
	cases := []struct {
		name    string
		readers string
	}{
		{
			name: "missing_source",
			readers: `{
  "schema_version": 1,
  "command_options": {
    "commands": {"tool": ["--alg"]},
    "sources": [],
    "review_by": "2027-06-30"
  }
}`,
		},
		{
			name: "duplicate_option",
			readers: `{
  "schema_version": 1,
  "command_options": {
    "commands": {"tool": ["--alg", "--alg"]},
    "sources": [{"title": "Manual", "url": "https://example.com", "accessed": "2026-12-18"}],
    "review_by": "2027-06-30"
  }
}`,
		},
		{
			name: "empty_commands",
			readers: `{
  "schema_version": 1,
  "command_options": {
    "commands": {},
    "sources": [{"title": "Manual", "url": "https://example.com", "accessed": "2026-12-18"}],
    "review_by": "2027-06-30"
  }
}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fsys := fstest.MapFS{
				"entities/aes.json": &fstest.MapFile{Data: []byte(minimalEntity)},
				"readers.json":      &fstest.MapFile{Data: []byte(tc.readers)},
			}
			if _, err := knowledge.Load(fsys); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	good := fstest.MapFS{
		"entities/aes.json": &fstest.MapFile{Data: []byte(minimalEntity)},
		"readers.json": &fstest.MapFile{Data: []byte(`{
  "schema_version": 1,
  "command_options": {
    "commands": {"mytool": ["--alg", "-k"]},
    "sources": [{"title": "Manual", "url": "https://example.com", "accessed": "2026-12-18"}],
    "review_by": "2027-06-30"
  }
}`)},
		"bindings/shell.json": &fstest.MapFile{Data: []byte(`{
  "schema_version": 1,
  "bindings": [{
    "id": "shell-mytool-alg",
    "language": "shell",
    "library": "mytool",
    "symbol": "mytool",
    "any_arg_name": "--alg",
    "role": "encrypt",
    "entity_from": {"arg": -1, "name": "--alg", "parse": "name", "rest": true},
    "tests": {"positive": [{"code": "mytool --alg AES", "expect": "AES"}], "negative": [{"code": "mytool --other", "expect": "none"}]},
    "sources": [{"title": "Manual", "url": "https://example.com", "accessed": "2026-12-18"}],
    "review_by": "2027-06-30"
  }]
}`)},
	}
	kb, err := knowledge.Load(good)
	if err != nil {
		t.Fatalf("good command_options / any_arg_name load failed: %v", err)
	}
	if !kb.ReaderData().HasOption("mytool", "--alg") {
		t.Fatalf("ReaderData().HasOption(mytool, --alg) = false, want true")
	}
}
