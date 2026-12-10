package core_test

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
)

func knLoad(t *testing.T) *knowledge.KB {
	t.Helper()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	return kb
}

const knSrc = `{"title":"s","url":"https://example.org/s","accessed":"2026-01-01"}`

// knEnt builds an entity JSON object with the required fields.
func knEnt(id, typ, extra string) string {
	if extra != "" {
		extra = "," + extra
	}
	return `{"id":"` + id + `","type":"` + typ + `","quantum":"not-applicable","sources":[` + knSrc + `],"review_by":"2027-01-01"` + extra + `}`
}

// knFS builds a small data directory: entities (comma separated objects) and
// an optional relations body.
func knFS(entities string, relations string) fstest.MapFS {
	fsys := fstest.MapFS{
		"entities/test.json": {Data: []byte(`{"schema_version":1,"entities":[` + entities + `]}`)},
	}
	if relations != "" {
		fsys["relations.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,` + relations + `}`)}
	}
	return fsys
}

func TestEmbeddedKnowledgeLoads(t *testing.T) {
	kb := knLoad(t)
	if kb.Len() < 150 {
		t.Fatalf("expected the Tier 1 knowledge base (150+ entities), got %d", kb.Len())
	}
	if len(kb.Files()) < 8 {
		t.Fatalf("expected the data split over several files, got %v", kb.Files())
	}
}

// Names match as complete names only. A longer name that merely contains a
// shorter one must never resolve to it.
func TestResolveWholeNamesOnly(t *testing.T) {
	kb := knLoad(t)
	cases := []struct{ name, want string }{
		{"SHA-256", "SHA-256"},
		{"sha256", "SHA-256"},
		{"SHA2-256", "SHA-256"},
		{"sha_256", "SHA-256"},
		{"SHA-512/256", "SHA-512/256"},
		{"sha512_256", "SHA-512/256"},
		{"AES256", "AES-256"},
		{"RS256", "SHA256withRSA"},
		{"  Sha-256 ", "SHA-256"},
	}
	for _, c := range cases {
		e, ok := kb.Resolve(c.name)
		if !ok || e.ID != c.want {
			t.Errorf("Resolve(%q) = %q, %v; want %q", c.name, e.ID, ok, c.want)
		}
	}
	for _, name := range []string{"sha2562", "SHA-256-extra", "xsha256", "sha51", "SHA-2256", "", "aes-256-gcm-extra", "pycryp", "tls", "TLS 1", "sha-"} {
		if e, ok := kb.Resolve(name); ok {
			t.Errorf("Resolve(%q) = %q; a partial or unknown name must not resolve", name, e.ID)
		}
	}
}

// Near-miss names are different things and must stay different entities.
func TestNearMissNamesStayDistinct(t *testing.T) {
	kb := knLoad(t)
	pairs := [][2]string{
		{"sha512_256", "sha256"},
		{"SHA3-256", "Keccak-256"},
		{"HMAC-MD5", "MD5"},
		{"pycrypto", "pycryptodome"},
		{"HMAC-SHA-256", "SHA-256"},
		{"SHA-512/224", "SHA-224"},
		{"SHA-224", "SHA-256"},
		{"SHA-1", "SHA-256"},
		{"TLS 1.0", "TLS 1.1"},
		{"SSLv3", "TLS 1.0"},
		{"RC4", "RC2"},
		{"AES-ECB", "AES-GCM"},
		{"AES-128", "AES-256"},
		{"ML-KEM-512", "ML-KEM-768"},
		{"Kyber768", "ML-KEM-768"},
		{"Dilithium3", "ML-DSA-65"},
		{"3DES", "DES"},
		{"Argon2id", "Argon2i"},
		{"X25519", "Ed25519"},
		{"RSASSA-PSS", "RSASSA-PKCS1-v1_5"},
		{"RSAES-OAEP", "RSAES-PKCS1-v1_5"},
		{"SHA3-256", "SHAKE128"},
		{"DH-group1", "DH-group14"},
		{"P-256", "secp256k1"},
	}
	for _, p := range pairs {
		a, okA := kb.Resolve(p[0])
		b, okB := kb.Resolve(p[1])
		if !okA || !okB {
			t.Errorf("%q (%v) and %q (%v) must both resolve", p[0], okA, p[1], okB)
			continue
		}
		if a.ID == b.ID {
			t.Errorf("%q and %q resolve to the same entity %q", p[0], p[1], a.ID)
		}
	}
	// A near-miss is not an alias of the thing it resembles.
	for _, name := range []string{"keccak-sha3-256", "hmacmd5-md5", "pycrypto-dome", "sha-512-256-sha-256"} {
		if _, ok := kb.Resolve(name); ok {
			t.Errorf("%q must not resolve", name)
		}
	}
}

// Each ecosystem's own spelling is an explicit alias in the data.
func TestEcosystemNamesResolve(t *testing.T) {
	kb := knLoad(t)
	cases := []struct{ eco, name, want string }{
		{"jca", "DESede", "3DES"},
		{"jca", "HmacSHA256", "HMAC-SHA-256"},
		{"jca", "SHA256withECDSA", "SHA256withECDSA"},
		{"jca", "AES/GCM/NoPadding", "AES-GCM"},
		{"jca", "AES/CBC/PKCS5Padding", "AES-CBC"},
		{"jca", "AES/ECB/PKCS5Padding", "AES-ECB"},
		{"jca", "RSA/ECB/PKCS1Padding", "RSAES-PKCS1-v1_5"},
		{"jca", "ARCFOUR", "RC4"},
		{"jca", "TLSv1", "TLS-1.0"},
		{"hashlib", "sha3_256", "SHA3-256"},
		{"hashlib", "sha512_256", "SHA-512/256"},
		{"hashlib", "shake_128", "SHAKE128"},
		{"openssl", "SHA512-256", "SHA-512/256"},
		{"openssl", "ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
		{"openssl", "RC4-SHA", "TLS_RSA_WITH_RC4_128_SHA"},
		{"go", "crypto/md5", "MD5"},
		{"go", "crypto/rand", "OS-CSPRNG"},
		{"go", "tls.VersionTLS10", "TLS-1.0"},
		{"node", "sha512-256", "SHA-512/256"},
		{"dotnet", "System.Security.Cryptography.TripleDES", "3DES"},
		{"dotnet", "SslProtocols.Tls", "TLS-1.0"},
		{"rustcrypto", "md-5", "MD5"},
		{"jose", "HS256", "HMAC-SHA-256"},
		{"jose", "RS256", "SHA256withRSA"},
		{"jose", "ES256", "SHA256withECDSA"},
		{"jose", "PS384", "RSASSA-PSS-SHA384"},
		{"jose", "EdDSA", "EdDSA"},
		{"jose", "RSA1_5", "RSAES-PKCS1-v1_5"},
		{"jose", "none", "JWS-none"},
		{"tls", "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"},
		{"tls", "X25519MLKEM768", "X25519MLKEM768"},
		{"tls", "x25519", "X25519"},
		{"tls", "ffdhe2048", "ffdhe2048"},
		{"ssh", "hmac-sha2-256", "HMAC-SHA-256"},
		{"ssh", "ssh-rsa", "SHA1withRSA"},
		{"ssh", "diffie-hellman-group1-sha1", "ssh-dh-group1-sha1"},
		{"ssh", "mlkem768x25519-sha256", "mlkem768x25519-sha256"},
		{"ssh", "ssh-ed25519", "Ed25519"},
	}
	for _, c := range cases {
		e, ok := kb.ResolveIn(c.eco, c.name)
		if !ok || e.ID != c.want {
			t.Errorf("ResolveIn(%s, %q) = %q, %v; want %q", c.eco, c.name, e.ID, ok, c.want)
		}
	}
}

// A scoped name means something only inside its ecosystem.
func TestScopedNamesResolveOnlyInTheirEcosystem(t *testing.T) {
	kb := knLoad(t)
	if e, ok := kb.ResolveIn("jose", "none"); !ok || e.ID != "JWS-none" {
		t.Fatalf("jose none = %q, %v", e.ID, ok)
	}
	for _, name := range []string{"none", "dir", "ECDH-ES"} {
		if e, ok := kb.Resolve(name); ok {
			t.Errorf("Resolve(%q) = %q; a scoped name must not resolve outside its ecosystem", name, e.ID)
		}
	}
	if _, ok := kb.ResolveIn("tls", "none"); ok {
		t.Error("tls none must not resolve")
	}
	if e, ok := kb.ResolveIn("jose", "ECDH-ES+A128KW"); !ok || e.ID != "ECDH" {
		t.Errorf("jose ECDH-ES+A128KW = %q, %v", e.ID, ok)
	}
}

func TestResolveOID(t *testing.T) {
	kb := knLoad(t)
	cases := map[string]string{
		"2.16.840.1.101.3.4.2.1":  "SHA-256",
		"2.16.840.1.101.3.4.2.8":  "SHA3-256",
		"2.16.840.1.101.3.4.2.6":  "SHA-512/256",
		"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
		"1.2.840.113549.1.1.1":    "RSA",
		"1.2.840.113549.1.1.11":   "SHA256withRSA",
		"1.2.840.113549.1.5.12":   "PBKDF2",
		"1.2.840.113549.2.5":      "MD5",
		"1.3.101.112":             "Ed25519",
		"1.3.101.110":             "X25519",
		"1.2.840.10045.3.1.7":     "P-256",
		"1.3.14.3.2.26":           "SHA-1",
		"1.2.840.113549.3.7":      "3DES",
	}
	for oid, want := range cases {
		if e, ok := kb.ResolveOID(oid); !ok || e.ID != want {
			t.Errorf("ResolveOID(%s) = %q, %v; want %q", oid, e.ID, ok, want)
		}
	}
	if _, ok := kb.ResolveOID("2.16.840.1.101.3.4.2"); ok {
		t.Error("a prefix of an OID must not resolve")
	}
	if _, ok := kb.ResolveOID("2.16.840.1.101.3.4.2.1.0"); ok {
		t.Error("an OID extended by an arc must not resolve")
	}
}

func TestCompositeDecomposes(t *testing.T) {
	kb := knLoad(t)
	parts := kb.Parts("SHA256withRSA")
	if len(parts) != 2 || parts[0].Entity != "SHA-256" || parts[1].Entity != "RSA" {
		t.Fatalf("unexpected parts %+v", parts)
	}
	if got := kb.Parts("HMAC-MD5"); len(got) != 2 || got[0].Entity != "HMAC" || got[1].Entity != "MD5" || got[1].Role != "hash" {
		t.Errorf("HMAC-MD5 parts %+v", got)
	}
	if got := kb.Parts("X25519MLKEM768"); len(got) != 2 || got[0].Entity != "ML-KEM-768" || got[1].Entity != "X25519" {
		t.Errorf("X25519MLKEM768 parts %+v", got)
	}
	got := kb.Parts("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	var ents []string
	for _, p := range got {
		ents = append(ents, p.Entity+"/"+p.Role)
	}
	want := "ECDH/key-agree RSA/sign AES-128/encrypt GCM/encrypt SHA-256/kdf"
	if strings.Join(ents, " ") != want {
		t.Errorf("TLS suite parts = %v", ents)
	}
	if kb.Parts("SHA-256") != nil {
		t.Error("a plain entity has no parts")
	}
}

// Replacement depends on the role: RSA is replaced differently for key
// agreement and for signatures.
func TestReplacementDependsOnRole(t *testing.T) {
	kb := knLoad(t)
	if got := kb.ReplacedBy("RSA", "key-agree"); len(got) != 1 || got[0] != "ML-KEM-768" {
		t.Errorf("RSA key-agree -> %v", got)
	}
	if got := kb.ReplacedBy("RSA", "sign"); len(got) != 1 || got[0] != "ML-DSA-65" {
		t.Errorf("RSA sign -> %v", got)
	}
	if got := kb.ReplacedBy("RSA", "hash"); got != nil {
		t.Errorf("RSA has no hash replacement, got %v", got)
	}
	if got := kb.ReplacedBy("SHA-1", "hash"); len(got) != 1 || got[0] != "SHA-256" {
		t.Errorf("SHA-1 hash -> %v", got)
	}
	if got := kb.ReplacedBy("SHA-1", "sign"); got != nil {
		t.Errorf("SHA-1 has no replacement as a signature role, got %v", got)
	}
}

// Children inherit replacements from parents in the shipped data.
func TestReplacementInheritedInShippedData(t *testing.T) {
	kb := knLoad(t)
	cases := []struct{ id, role, want string }{
		{"RSASSA-PSS", "sign", "ML-DSA-65"},
		{"RSA-key-transport", "key-agree", "ML-KEM-768"},
		{"DH-group1", "key-agree", "ML-KEM-768"},
		{"X25519", "key-agree", "ML-KEM-768"},
		{"Ed25519", "sign", "ML-DSA-65"},
		{"P-256", "key-agree", "ML-KEM-768"},
		{"ECDSA", "sign", "ML-DSA-65"},
	}
	for _, c := range cases {
		if got := kb.ReplacedBy(c.id, c.role); len(got) != 1 || got[0] != c.want {
			t.Errorf("ReplacedBy(%s, %s) = %v; want [%s]", c.id, c.role, got, c.want)
		}
	}
	r, ok := kb.ReplacementRule("Ed25519", "sign")
	if !ok || r.From != "EdDSA" {
		t.Errorf("Ed25519 sign rule is declared on EdDSA, got %+v", r)
	}
	// Non-quantum legacy replacements.
	for id, want := range map[string]string{"DES": "AES-256", "RC4": "AES-256", "MD5": "SHA-256", "HMAC-MD5": "HMAC-SHA-256", "Dual_EC_DRBG": "CTR_DRBG", "MT19937": "OS-CSPRNG", "AES-ECB": "AES-GCM"} {
		role := map[string]string{"DES": "encrypt", "RC4": "encrypt", "MD5": "hash", "HMAC-MD5": "mac", "Dual_EC_DRBG": "rng", "MT19937": "rng", "AES-ECB": "encrypt"}[id]
		if got := kb.ReplacedBy(id, role); len(got) != 1 || got[0] != want {
			t.Errorf("ReplacedBy(%s, %s) = %v; want [%s]", id, role, got, want)
		}
	}
}

// A child inherits a replacement declared on its parent; its own rule wins.
func TestReplacementInheritedFromParent(t *testing.T) {
	fsys := knFS(
		knEnt("A", "hash", "")+","+knEnt("A-1", "hash", `"parent":"A"`)+","+knEnt("A-2", "hash", `"parent":"A-1"`)+","+knEnt("B", "hash", "")+","+knEnt("C", "hash", ""),
		`"replaced_by":[{"from":"A","role":"hash","to":["B"]},{"from":"A-2","role":"hash","to":["C"]}]`)
	kb, err := knowledge.Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if got := kb.ReplacedBy("A-1", "hash"); len(got) != 1 || got[0] != "B" {
		t.Fatalf("child did not inherit: %v", got)
	}
	if got := kb.ReplacedBy("A-2", "hash"); len(got) != 1 || got[0] != "C" {
		t.Fatalf("own rule must win over the parent's: %v", got)
	}
	if got := kb.Ancestors("A-2"); strings.Join(got, ",") != "A-1,A" {
		t.Errorf("ancestors = %v", got)
	}
	if got := kb.Children("A"); len(got) != 1 || got[0] != "A-1" {
		t.Errorf("children = %v", got)
	}
	if rs := kb.ReplacementsFor("A-2"); len(rs) != 1 || rs[0].From != "A-2" {
		t.Errorf("ReplacementsFor = %+v", rs)
	}
}

func TestEffectiveQuantumInherits(t *testing.T) {
	fsys := knFS(
		`{"id":"P","type":"public-key","quantum":"shor-vulnerable","sources":[`+knSrc+`],"review_by":"2027-01-01"},`+
			`{"id":"P-1","type":"public-key","parent":"P","sources":[`+knSrc+`],"review_by":"2027-01-01"}`, "")
	kb, err := knowledge.Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if got := kb.EffectiveQuantum("P-1"); got != "shor-vulnerable" {
		t.Errorf("EffectiveQuantum = %q", got)
	}
	k := knLoad(t)
	for id, want := range map[string]string{"RSA": "shor-vulnerable", "AES-256": "grover-reduced", "ML-KEM-768": "pq-safe", "SHA-256": "grover-reduced", "X25519MLKEM768": "pq-safe", "Ed25519": "shor-vulnerable"} {
		if got := k.EffectiveQuantum(id); got != want {
			t.Errorf("%s quantum = %q; want %q", id, got, want)
		}
	}
}

func TestValidationRejectsBadData(t *testing.T) {
	e := func(body string) fstest.MapFS { return knFS(body, "") }
	ok := func(id string) string { return knEnt(id, "hash", "") }
	bad := map[string]fstest.MapFS{
		"duplicate id":    e(ok("A") + "," + ok("A")),
		"no source":       e(`{"id":"A","type":"hash","sources":[],"review_by":"2027-01-01"}`),
		"no review_by":    e(`{"id":"A","type":"hash","sources":[` + knSrc + `]}`),
		"bad review_by":   e(`{"id":"A","type":"hash","sources":[` + knSrc + `],"review_by":"next year"}`),
		"bad accessed":    e(`{"id":"A","type":"hash","sources":[{"title":"s","url":"https://x","accessed":"yesterday"}],"review_by":"2027-01-01"}`),
		"bad url":         e(`{"id":"A","type":"hash","sources":[{"title":"s","url":"ftp://x","accessed":"2026-01-01"}],"review_by":"2027-01-01"}`),
		"source no title": e(`{"id":"A","type":"hash","sources":[{"url":"https://x","accessed":"2026-01-01"}],"review_by":"2027-01-01"}`),
		"unknown type":    e(knEnt("A", "gadget", "")),
		"bad status tag":  e(knEnt("A", "hash", `"status":["spicy"]`)),
		"bad ecosystem":   e(knEnt("A", "hash", `"names":{"cobol":["a"]}`)),
		"bad scoped eco":  e(knEnt("A", "hash", `"scoped_names":{"cobol":["a"]}`)),
		"bad oid":         e(knEnt("A", "hash", `"oids":["1.2.x"]`)),
		"short oid":       e(knEnt("A", "hash", `"oids":["1"]`)),
		"leading zero":    e(knEnt("A", "hash", `"oids":["1.02.3"]`)),
		"oid collision":   e(knEnt("A", "hash", `"oids":["1.2.3"]`) + "," + knEnt("B", "hash", `"oids":["1.2.3"]`)),
		"unknown parent":  e(knEnt("A", "hash", `"parent":"Z"`)),
		"alias collision": e(knEnt("A", "hash", `"aliases":["x-1"]`) + "," + knEnt("B", "hash", `"aliases":["X_1"]`)),
		"names collision": e(knEnt("A", "hash", `"names":{"jca":["Same"]}`) + "," + knEnt("B", "hash", `"names":{"openssl":["same"]}`)),
		"empty alias":     e(knEnt("A", "hash", `"aliases":["  "]`)),
		"parent cycle":    e(knEnt("A", "hash", `"parent":"B"`) + "," + knEnt("B", "hash", `"parent":"A"`)),
		"unknown field":   e(knEnt("A", "hash", `"surprise":1`)),
		"negative bits":   e(knEnt("A", "hash", `"security_bits":-1`)),
		"bad quantum val": e(`{"id":"A","type":"hash","quantum":"maybe","sources":[` + knSrc + `],"review_by":"2027-01-01"}`),
		"no entities":     fstest.MapFS{"relations.json": {Data: []byte(`{"schema_version":1}`)}},
		"stray file":      {"entities/a.json": {Data: []byte(`{"schema_version":1,"entities":[` + ok("A") + `]}`)}, "notes.json": {Data: []byte(`{}`)}},
		"not json":        {"entities/a.json": {Data: []byte(`{"schema_version":1,"entities":[`)}},
		"trailing data":   {"entities/a.json": {Data: []byte(`{"schema_version":1,"entities":[` + ok("A") + `]} {}`)}},
		"missing version": {"entities/a.json": {Data: []byte(`{"entities":[` + ok("A") + `]}`)}},
		"future version":  {"entities/a.json": {Data: []byte(`{"schema_version":2,"entities":[` + ok("A") + `]}`)}},
		"dup across file": {
			"entities/a.json": {Data: []byte(`{"schema_version":1,"entities":[` + ok("A") + `]}`)},
			"entities/b.json": {Data: []byte(`{"schema_version":1,"entities":[` + ok("A") + `]}`)},
		},
	}
	for name, fsys := range bad {
		if _, err := knowledge.Load(fsys); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	rel := func(body string) fstest.MapFS {
		return knFS(ok("A")+","+ok("B")+","+knEnt("OLD", "hash", `"status":["broken"]`), body)
	}
	badRel := map[string]fstest.MapFS{
		"unknown role":        rel(`"replaced_by":[{"from":"A","role":"nonsense","to":["B"]}]`),
		"unknown from":        rel(`"replaced_by":[{"from":"Z","role":"hash","to":["B"]}]`),
		"unknown to":          rel(`"replaced_by":[{"from":"A","role":"hash","to":["Z"]}]`),
		"empty to":            rel(`"replaced_by":[{"from":"A","role":"hash","to":[]}]`),
		"self replacement":    rel(`"replaced_by":[{"from":"A","role":"hash","to":["A"]}]`),
		"duplicate rule":      rel(`"replaced_by":[{"from":"A","role":"hash","to":["B"]},{"from":"A","role":"hash","to":["B"]}]`),
		"recommends a broken": rel(`"replaced_by":[{"from":"A","role":"hash","to":["OLD"]}]`),
		"composite unknown":   rel(`"composed_of":[{"id":"Z","parts":[{"entity":"A","role":"hash"},{"entity":"B","role":"hash"}]}]`),
		"composite one part":  rel(`"composed_of":[{"id":"A","parts":[{"entity":"B","role":"hash"}]}]`),
		"composite bad role":  rel(`"composed_of":[{"id":"A","parts":[{"entity":"B","role":"x"},{"entity":"B","role":"hash"}]}]`),
		"composite bad part":  rel(`"composed_of":[{"id":"A","parts":[{"entity":"Z","role":"hash"},{"entity":"B","role":"hash"}]}]`),
		"composite itself":    rel(`"composed_of":[{"id":"A","parts":[{"entity":"A","role":"hash"},{"entity":"B","role":"hash"}]}]`),
		"composite twice":     rel(`"composed_of":[{"id":"A","parts":[{"entity":"B","role":"hash"},{"entity":"B","role":"mac"}]},{"id":"A","parts":[{"entity":"B","role":"hash"},{"entity":"B","role":"mac"}]}]`),
		"unknown rel field":   rel(`"wat":1`),
	}
	for name, fsys := range badRel {
		if _, err := knowledge.Load(fsys); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// And the good fixture loads, so the table above fails for the stated reason.
	if _, err := knowledge.Load(rel(`"replaced_by":[{"from":"A","role":"hash","to":["B"]}]`)); err != nil {
		t.Fatalf("good fixture: %v", err)
	}
}

// Load reports every problem, not only the first.
func TestValidationReportsAllProblems(t *testing.T) {
	_, err := knowledge.Load(knFS(knEnt("A", "gadget", "")+","+knEnt("B", "hash", `"status":["spicy"]`), ""))
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "gadget") || !strings.Contains(msg, "spicy") {
		t.Errorf("both problems should be reported: %v", err)
	}
}

// A source that carries a verify flag marks the entity as unverified.
func TestVerifyFlagIsDerived(t *testing.T) {
	flagged := `{"id":"U","type":"hash","quantum":"not-applicable","sources":[{"title":"s","url":"https://x","accessed":"2026-01-01","verify":true}],"review_by":"2027-01-01"}`
	fsys := knFS(flagged+","+knEnt("V", "hash", ""), "")
	kb, err := knowledge.Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := kb.Entity("U")
	v, _ := kb.Entity("V")
	if !u.Verify || u.Verified() || v.Verify || !v.Verified() {
		t.Errorf("verify flags wrong: U=%+v V=%+v", u.Verify, v.Verify)
	}
	if got := kb.Unverified(); len(got) != 1 || got[0] != "U" {
		t.Errorf("Unverified = %v", got)
	}
}

func TestStaleEntriesAreReported(t *testing.T) {
	kb := knLoad(t)
	if got := kb.Stale(time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)); len(got) != 0 {
		t.Errorf("nothing should be stale today, got %v", got)
	}
	if got := kb.Stale(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)); len(got) != kb.Len() {
		t.Errorf("everything should be stale in 2030, got %d of %d", len(got), kb.Len())
	}
	if got := kb.StaleRules(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)); len(got) == 0 {
		t.Error("policy rules go stale too")
	}
	// The boundary: review_by on the day itself is not yet stale.
	fsys := knFS(knEnt("A", "hash", ""), "")
	one, err := knowledge.Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if got := one.Stale(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); len(got) != 0 {
		t.Errorf("review_by day itself is not stale: %v", got)
	}
	if got := one.Stale(time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)); len(got) != 1 {
		t.Errorf("the day after review_by is stale: %v", got)
	}
}

// Every shipped entity has a primary-looking source with an access date, a
// review date, and a quantum status where it applies.
func TestEveryEntityHasSourceReviewAndQuantum(t *testing.T) {
	kb := knLoad(t)
	for _, id := range kb.IDs() {
		e, _ := kb.Entity(id)
		if len(e.Sources) == 0 || e.ReviewBy == "" {
			t.Errorf("%s: missing source or review_by", id)
		}
		if e.Type != "mode" && e.Type != "padding" && e.Type != "protocol" && e.Type != "library" && kb.EffectiveQuantum(id) == "" {
			t.Errorf("%s (%s): no quantum status", id, e.Type)
		}
		for _, s := range e.Sources {
			if s.Verify && !e.Verify {
				t.Errorf("%s: source verify flag not reflected on the entity", id)
			}
		}
	}
}

// Tier 1 from docs/PLAN.md section 4 must be present.
func TestTier1Coverage(t *testing.T) {
	kb := knLoad(t)
	names := []string{
		// public key
		"RSA", "DH", "DSA", "ECDSA", "ECDH", "P-256", "P-384", "P-521", "secp256k1", "brainpoolP256r1", "Ed25519", "X25519", "ElGamal",
		// broken or legacy
		"MD2", "MD4", "MD5", "SHA-1", "DES", "3DES", "RC4", "ECB", "CBC", "RSAES-PKCS1-v1_5", "SSL-2.0", "SSL-3.0", "TLS-1.0", "TLS-1.1",
		"Dual_EC_DRBG", "SIKE", "Rainbow",
		// modern
		"AES", "GCM", "CCM", "ChaCha20-Poly1305", "SHA-2", "SHA-3", "SHA-256", "SHA-512", "SHA3-256", "SHAKE128", "SHAKE256", "HMAC", "KMAC128",
		"HKDF", "PBKDF2", "Argon2id", "scrypt", "bcrypt", "Hash_DRBG", "HMAC_DRBG", "CTR_DRBG", "ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS",
		"X25519MLKEM768", "SecP256r1MLKEM768", "TLS-1.2", "TLS-1.3",
		// tier 2
		"FN-DSA", "HQC", "FrodoKEM", "Classic-McEliece", "Ascon-AEAD128", "BLAKE2b", "BLAKE3", "Camellia", "ARIA", "SM3", "SM4", "CMAC", "GMAC", "XTS", "GCM-SIV", "AES-KW",
		// libraries
		"pycrypto", "pycryptodome", "cryptography", "OpenSSL", "BouncyCastle", "libsodium",
	}
	for _, n := range names {
		if _, ok := kb.Resolve(n); !ok {
			t.Errorf("Tier 1/2 name %q does not resolve", n)
		}
	}
}

func TestStatusTagsOfKnownWeakThings(t *testing.T) {
	kb := knLoad(t)
	want := map[string]string{
		"RC4": "broken", "MD5": "broken-collision", "SHA-1": "broken-collision", "SIKE": "broken", "ECB": "pattern-leaking",
		"CBC": "unauthenticated", "DES": "broken", "Dual_EC_DRBG": "backdoored", "3DES": "withdrawn", "SSL-3.0": "deprecated",
		"TLS-1.0": "deprecated", "MT19937": "non-cryptographic", "XOR-cipher": "insecure-by-design", "pycrypto": "unmaintained",
		"JWS-none": "insecure-by-design", "DSA": "legacy", "DH-group1": "deprecated", "FN-DSA": "draft",
	}
	for id, tag := range want {
		e, ok := kb.Resolve(id)
		if !ok || !e.HasStatus(tag) {
			t.Errorf("%s should carry status %q (got %+v)", id, tag, e.Status)
		}
	}
	for _, id := range []string{"SHA-256", "AES-256", "ML-KEM-768", "SHA3-256", "GCM"} {
		e, _ := kb.Resolve(id)
		if len(e.Status) != 0 {
			t.Errorf("%s should carry no status tag, has %v", id, e.Status)
		}
	}
}

// Facts that were not read from a primary source stay flagged.
func TestUnconfirmedFactsStayFlagged(t *testing.T) {
	kb := knLoad(t)
	for _, id := range []string{"BLAKE3", "RIPEMD-160", "XOR-cipher", "LCG", "sntrup761", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "Dual_EC_DRBG", "EVP_BytesToKey"} {
		e, ok := kb.Entity(id)
		if !ok {
			t.Errorf("%s missing", id)
			continue
		}
		if e.Verified() {
			t.Errorf("%s rests on a secondary or unread source and must stay verify: true", id)
		}
	}
	// Read in primary form on 2026-12-10 (stage 15).
	for _, id := range []string{"Keccak-256", "RC2", "Blowfish", "MD2", "MD4", "Kyber", "Dilithium", "SPHINCS+", "Rainbow", "Classic-McEliece", "FrodoKEM", "PBKDF1", "DES",
		"SHA-256", "AES", "ML-KEM-768", "RC4", "MD5", "SHA-1", "RSA", "3DES", "SIKE"} {
		if e, _ := kb.Entity(id); !e.Verified() {
			t.Errorf("%s was read in primary form and should not be flagged", id)
		}
	}
}

func TestLibrariesAreEntities(t *testing.T) {
	kb := knLoad(t)
	for name, want := range map[string]string{"PyCrypto": "pycrypto", "PyCryptodome": "pycryptodome", "Bouncy Castle": "BouncyCastle", "node-forge": "node-forge", "crypto-js": "crypto-js", "ring": "ring"} {
		if e, ok := kb.Resolve(name); !ok || e.ID != want || e.Type != "library" {
			t.Errorf("Resolve(%q) = %+v, %v", name, e.ID, ok)
		}
	}
}
