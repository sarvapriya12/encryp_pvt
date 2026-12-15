package core_test

import (
	"testing"
	"testing/fstest"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
)

func TestKnowledgeReadersLoads(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatalf("knowledge.Load: %v", err)
	}
	rd := kb.ReaderData()
	if len(rd.Shell.Digests) == 0 || len(rd.Shell.Ciphers) == 0 || len(rd.Shell.CipherPrefixes) == 0 || len(rd.Shell.Protocols) == 0 {
		t.Fatalf("expected non-empty shell reader data, got %+v", rd.Shell)
	}
	if len(rd.Lists) == 0 {
		t.Fatalf("expected non-empty config list rules")
	}
}

func TestKnowledgeReadersValidation(t *testing.T) {
	t.Parallel()

	minimalEntity := `{
  "schema_version": 1,
  "entities": [
    {
      "id": "aes",
      "type": "block-cipher",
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
  "openssl": {
    "digests": ["md5"],
    "ciphers": ["des"],
    "cipher_prefixes": ["aes-"],
    "protocols": {"-ssl2": "SSLv2"},
    "sources": [],
    "review_by": "2027-06-30",
    "verify": true
  }
}`,
		},
		{
			name: "bad_date",
			readers: `{
  "schema_version": 1,
  "openssl": {
    "digests": ["md5"],
    "ciphers": ["des"],
    "cipher_prefixes": ["aes-"],
    "protocols": {"-ssl2": "SSLv2"},
    "sources": [{"title": "OpenSSL", "url": "https://docs.openssl.org/3.0/man1/", "accessed": "2026-12-15"}],
    "review_by": "2027/06/30",
    "verify": true
  }
}`,
		},
		{
			name: "duplicate_name",
			readers: `{
  "schema_version": 1,
  "openssl": {
    "digests": ["md5", "md5"],
    "ciphers": ["des"],
    "cipher_prefixes": ["aes-"],
    "protocols": {"-ssl2": "SSLv2"},
    "sources": [{"title": "OpenSSL", "url": "https://docs.openssl.org/3.0/man1/", "accessed": "2026-12-15"}],
    "review_by": "2027-06-30",
    "verify": true
  }
}`,
		},
		{
			name: "empty_clause",
			readers: `{
  "schema_version": 1,
  "config_lists": {
    "rules": [
      {"kind": "ssh-kex", "any": [[]]}
    ],
    "sources": [{"title": "OpenSSH", "url": "https://man.openbsd.org/sshd_config", "accessed": "2026-12-15"}],
    "review_by": "2027-06-30",
    "verify": true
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
			_, err := knowledge.Load(fsys)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
