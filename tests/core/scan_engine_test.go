package core_test

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
)

// The engine tests use a small synthetic knowledge base (entities, relations,
// bindings) so they do not depend on the real binding data.

func scanengEnt(id, typ, parent, extra string) string {
	s := `{"id":"` + id + `","type":"` + typ + `","quantum":"not-applicable","sources":[` + knSrc + `],"review_by":"2027-01-01"`
	if parent != "" {
		s += `,"parent":"` + parent + `"`
	}
	if extra != "" {
		s += "," + extra
	}
	return s + "}"
}

const scanengRelations = `"composed_of":[
 {"id":"AES-GCM","parts":[{"entity":"AES","role":"encrypt"},{"entity":"GCM","role":"encrypt"}]},
 {"id":"AES-ECB","parts":[{"entity":"AES","role":"encrypt"},{"entity":"ECB","role":"encrypt"}]},
 {"id":"SHA256withRSA","parts":[{"entity":"SHA-256","role":"hash"},{"entity":"RSA","role":"sign"}]},
 {"id":"HMAC-SHA-256","parts":[{"entity":"HMAC","role":"mac"},{"entity":"SHA-256","role":"hash"}]}]`

// scanengBind builds a binding. target is `"entity":"X"` or `"entity_from":{...}`.
func scanengBind(id, lang, lib, sym, role, target, params string) string {
	return scanengBindSym(id, lang, lib, lib+"."+sym, role, target, params)
}

// scanengBindSym takes the full symbol (what the readers emit).
func scanengBindSym(id, lang, lib, symbol, role, target, params string) string {
	if params != "" {
		params = `"params":[` + params + `],`
	}
	return `{"id":"` + id + `","language":"` + lang + `","library":"` + lib + `","symbol":"` + symbol + `","role":"` + role + `",` +
		target + `,` + params +
		`"tests":{"positive":[{"code":"x","expect":"AES"}],"negative":[{"code":"y","expect":"none"}]},"sources":[` + knSrc + `],"review_by":"2027-01-01"}`
}

func scanengEntity(id string) string { return `"entity":"` + id + `"` }
func scanengFrom(arg int, parse string) string {
	return fmt.Sprintf(`"entity_from":{"arg":%d,"parse":"%s"}`, arg, parse)
}
func scanengParam(arg int, as, parse string) string {
	if parse != "" {
		return fmt.Sprintf(`{"arg":%d,"as":"%s","parse":"%s"}`, arg, as, parse)
	}
	return fmt.Sprintf(`{"arg":%d,"as":"%s"}`, arg, as)
}

func scanengKB(t testing.TB, extraBindings ...string) *knowledge.KB {
	t.Helper()
	ents := []string{
		scanengEnt("AES", "block-cipher", "", `"quantum":"grover-reduced","key_bits":[128,192,256]`),
		scanengEnt("AES-256", "block-cipher", "AES", `"key_bits":[256],"aliases":["AES256"]`),
		scanengEnt("3DES", "block-cipher", "", `"aliases":["DESede"],"status":["deprecated"]`),
		scanengEnt("ECB", "mode", "", `"status":["pattern-leaking"]`),
		scanengEnt("CBC", "mode", "", `"status":["unauthenticated"]`),
		scanengEnt("GCM", "aead", "", `"aliases":["GCM-mode"]`),
		scanengEnt("ChaCha20-Poly1305", "aead", "", ``),
		scanengEnt("AES-GCM", "composite-cipher", "", `"aliases":["AES/GCM/NoPadding"]`),
		scanengEnt("AES-ECB", "composite-cipher", "", `"aliases":["AES/ECB/PKCS5Padding"],"status":["pattern-leaking"]`),
		scanengEnt("SHA-2", "hash", "", ``),
		scanengEnt("SHA-256", "hash", "SHA-2", `"aliases":["SHA256","SHA2-256"],"quantum":"grover-reduced"`),
		scanengEnt("SHA-512/256", "hash", "SHA-2", `"aliases":["SHA512-256"]`),
		scanengEnt("SHA-1", "hash", "", `"aliases":["SHA1"],"status":["broken-collision","deprecated"]`),
		scanengEnt("MD5", "hash", "", `"status":["broken-collision"],"quantum":"grover-reduced"`),
		scanengEnt("HMAC", "mac", "", ``),
		scanengEnt("HMAC-SHA-256", "mac", "", `"aliases":["HS256"]`),
		scanengEnt("RSA", "public-key", "", `"quantum":"shor-vulnerable"`),
		scanengEnt("RSAES-OAEP", "padding", "RSA", `"aliases":["OAEP","RSA/ECB/OAEPPadding"]`),
		scanengEnt("SHA256withRSA", "composite-signature", "", `"quantum":"shor-vulnerable"`),
		scanengEnt("ECC", "public-key", "", `"quantum":"shor-vulnerable"`),
		scanengEnt("ECDSA", "signature", "ECC", `"quantum":"shor-vulnerable"`),
		scanengEnt("P-256", "curve", "ECC", `"aliases":["secp256r1"]`),
		scanengEnt("TLS-1.0", "protocol", "", `"aliases":["TLSv1","crypto/tls.VersionTLS10"],"status":["deprecated"]`),
		scanengEnt("PBKDF2", "kdf", "", ``),
		scanengEnt("ML-KEM-768", "kem", "", `"quantum":"pq-safe"`),
	}
	binds := []string{
		scanengBind("go-md5", "go", "crypto/md5", "Sum", "hash", scanengEntity("MD5"), ""),
		scanengBind("go-sha256-new", "go", "crypto/sha256", "New", "hash", scanengEntity("SHA-256"), ""),
		scanengBind("go-mlkem", "go", "crypto/mlkem", "GenerateKey768", "key-agree", scanengEntity("ML-KEM-768"), ""),
		scanengBind("go-rsa-gen", "go", "crypto/rsa", "GenerateKey", "encrypt", scanengEntity("RSA"), scanengParam(1, "key-bits", "")),
		scanengBind("go-rsa-oaep", "go", "crypto/rsa", "EncryptOAEP", "encrypt", scanengEntity("RSAES-OAEP"), scanengParam(0, "hash", "")),
		scanengBind("go-ecdsa-gen", "go", "crypto/ecdsa", "GenerateKey", "sign", scanengEntity("ECDSA"), scanengParam(0, "curve", "curve")),
		scanengBind("go-p256", "go", "crypto/elliptic", "P256", "sign", scanengEntity("P-256"), ""),
		scanengBind("go-tls-min", "go", "crypto/tls", "Config.MinVersion", "key-agree", scanengFrom(0, "protocol"), ""),
		scanengBind("go-aes-new", "go", "crypto/aes", "NewCipher", "encrypt", scanengEntity("AES"), ""),
		scanengBind("go-des-new", "go", "crypto/des", "NewCipher", "encrypt", scanengEntity("3DES"), ""),
		scanengBind("go-gcm", "go", "crypto/cipher", "NewGCM", "encrypt", scanengEntity("GCM"), ""),
		scanengBind("go-cbc", "go", "crypto/cipher", "NewCBCEncrypter", "encrypt", scanengEntity("CBC"), ""),
		scanengBind("py-hashlib-new", "python", "hashlib", "new", "hash", scanengFrom(0, "name"), ""),
		scanengBind("py-pbkdf2", "python", "hashlib", "pbkdf2_hmac", "kdf", scanengEntity("PBKDF2"),
			scanengParam(0, "hash", "")+","+scanengParam(3, "iterations", "")),
		scanengBind("py-aes-new", "python", "Crypto.Cipher", "AES.new", "encrypt", scanengEntity("AES"), scanengParam(0, "key-bytes", "")),
		scanengBind("py-hmac-jws", "python", "jwt", "encode", "mac", scanengFrom(0, "jose-alg"), ""),
		scanengBind("java-cipher", "java", "javax.crypto", "Cipher.getInstance", "encrypt", scanengFrom(0, "transformation"), ""),
		scanengBind("java-sig", "java", "java.security", "Signature.getInstance", "sign", scanengFrom(0, "name"), ""),
		scanengBind("java-other-cipher", "java", "org.other", "Cipher.getInstance", "encrypt", scanengEntity("3DES"), ""),
		scanengBind("java-lang-fake", "java", "java.lang", "Fake.digest", "hash", scanengEntity("MD5"), ""),
	}
	binds = append(binds, extraBindings...)
	fsys := fstest.MapFS{
		"entities/test.json": {Data: []byte(`{"schema_version":1,"entities":[` + strings.Join(ents, ",") + `]}`)},
		"relations.json":     {Data: []byte(`{"schema_version":1,` + scanengRelations + `}`)},
		"bindings/test.json": {Data: []byte(`{"schema_version":1,"bindings":[` + strings.Join(binds, ",") + `]}`)},
	}
	kb, err := knowledge.Load(fsys)
	if err != nil {
		t.Fatalf("synthetic knowledge base: %v", err)
	}
	return kb
}

// Observation builders.

func scanengCall(lang string, line, col int, fn, sym, raw string, args ...observe.Arg) observe.Observation {
	return observe.Observation{Kind: observe.KindCall, Lang: lang, File: "a/x." + lang, Line: line, Col: col, Function: fn, Symbol: sym, Args: args, Raw: raw}
}
func scanengImport(lang string, line int, sym, alias string) observe.Observation {
	return observe.Observation{Kind: observe.KindImport, Lang: lang, File: "a/x." + lang, Line: line, Col: 1, Symbol: sym, Value: alias}
}
func scanengLit(s string) observe.Arg {
	return observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: s}
}
func scanengNum(s string) observe.Arg {
	return observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: s}
}
func scanengIdent(s string) observe.Arg { return observe.Arg{Kind: observe.ArgIdentifier, Value: s} }
func scanengExpr(s string) observe.Arg  { return observe.Arg{Kind: observe.ArgExpression, Value: s} }
func scanengConst(name, resolved, prov string) observe.Arg {
	return observe.Arg{Kind: observe.ArgIdentifier, Value: name, Resolved: resolved, Provenance: prov}
}

// scanengMatch gives every python and go call the import that makes its symbol
// legitimate (the readers only qualify a name through an import); the import
// gate has its own test, which uses scanengMatchRaw.
func scanengMatch(t *testing.T, kb *knowledge.KB, opts scan.MatchOptions, tag string, obs ...observe.Observation) []finding.Finding {
	t.Helper()
	have := map[string]bool{}
	var add []observe.Observation
	for _, o := range obs {
		if o.Kind == observe.KindImport {
			have[o.Symbol] = true
		}
	}
	for _, o := range obs {
		if (o.Kind == observe.KindCall || o.Kind == observe.KindConfigKey) && (o.Lang == "python" || o.Lang == "go") {
			if i := strings.LastIndex(o.Symbol, "."); i > 0 && !have[o.Symbol[:i]] {
				have[o.Symbol[:i]] = true
				add = append(add, scanengImport(o.Lang, 1, o.Symbol[:i], ""))
			}
		}
	}
	return scanengMatchRaw(t, kb, opts, tag, append(append([]observe.Observation{}, obs...), add...)...)
}

func scanengMatchRaw(t *testing.T, kb *knowledge.KB, opts scan.MatchOptions, tag string, obs ...observe.Observation) []finding.Finding {
	t.Helper()
	observe.Sort(obs)
	eng := scan.NewEngine(scan.NewIndex(kb), opts)
	fs := eng.MatchFile(obs, tag)
	for _, f := range fs {
		if p := f.Validate(); len(p) > 0 {
			t.Errorf("invalid finding %+v: %v", f, p)
		}
		if f.Evidence == "verified" || f.Evidence == "implemented" {
			t.Errorf("the engine must never claim %s: %+v", f.Evidence, f)
		}
	}
	return fs
}

func scanengOne(t *testing.T, fs []finding.Finding) finding.Finding {
	t.Helper()
	if len(fs) != 1 {
		t.Fatalf("want exactly one finding, got %d: %+v", len(fs), fs)
	}
	return fs[0]
}

func TestScanengFixedEntity(t *testing.T) {
	kb := scanengKB(t)
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 7, 6, "hashes", "crypto/md5.Sum", "md5.Sum(d)", scanengIdent("d"))))
	if f.Status != "resolved" || f.Algorithm != "MD5" || f.Role != "hash" || f.Evidence != "called" || f.Confidence != "high" ||
		f.Rule != "go-md5" || f.Primitive != "hash" || f.Context != "security" || f.Function != "hashes" || f.Line != 7 || f.Col != 6 {
		t.Fatalf("%+v", f)
	}
	if strings.Join(f.Flags, ",") != "grover-reduced,weak" {
		t.Errorf("flags = %v", f.Flags)
	}
}

func TestScanengNominationOnly(t *testing.T) {
	kb := scanengKB(t)
	obs := []observe.Observation{
		scanengImport("go", 3, "crypto/md5", ""),
		scanengCall("go", 5, 1, "f", "md5.Sum", "md5.Sum(d)", scanengIdent("d")),                           // not qualified: no binding
		scanengCall("python", 5, 1, "f", "hashlib.md5().hexdigest", "hashlib.md5(x).hexdigest()"),          // chain: no binding
		{Kind: observe.KindLiteral, Lang: "go", File: "a/x.go", Line: 9, Value: "md5"},                     // a bare string
		{Kind: observe.KindConstant, Lang: "go", File: "a/x.go", Line: 10, Symbol: "md5Calls", Value: "0"}, // a name
		scanengCall("go", 11, 1, "f", "crypto/md5.Sumx", "x"),                                              // symbol match is exact
	}
	if fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal", obs...); len(fs) != 0 {
		t.Fatalf("nothing nominated by a binding must not become a finding: %+v", fs)
	}
}

func TestScanengNamesAreWholeNames(t *testing.T) {
	kb := scanengKB(t)
	cases := []struct {
		arg    observe.Arg
		status string
		alg    string
	}{
		{scanengLit("sha256"), "resolved", "SHA-256"},
		{scanengLit("SHA2_256"), "resolved", "SHA-256"},
		{scanengLit("sha512_256"), "resolved", "SHA-512/256"}, // its own entity, not SHA-256
		{scanengLit("sha-2256"), "unknown", ""},
		{scanengLit("sha256-and-more"), "unknown", ""},
		{scanengLit("md5 and sha1 here"), "unknown", ""},
		{scanengIdent("md5"), "unknown", ""}, // a variable called md5 is not the algorithm
		{scanengIdent("algo"), "unknown", ""},
		{scanengExpr(`"sha" + n`), "unknown", ""},
		{observe.Arg{Kind: observe.ArgUnknown, Value: "???"}, "unknown", ""},
	}
	for _, c := range cases {
		f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
			scanengCall("python", 4, 5, "f", "hashlib.new", "hashlib.new(x)", c.arg)))
		if f.Status != c.status || f.Algorithm != c.alg {
			t.Errorf("%+v: got %+v", c.arg, f)
		}
		if c.status == "unknown" && (f.Detail == "" || f.Candidates != nil || f.Confidence != "low") {
			t.Errorf("an unknown finding shows why: %+v", f)
		}
	}
}

func TestScanengResolvedConstantKeepsProvenance(t *testing.T) {
	kb := scanengKB(t)
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("python", 25, 12, "via_constant", "hashlib.new", "hashlib.new(LEGACY, data)",
			scanengConst("LEGACY", "sha1", "const LEGACY at hashes.py:4"), scanengIdent("data"))))
	if f.Status != "resolved" || f.Algorithm != "SHA-1" || !strings.Contains(f.Detail, "const LEGACY at hashes.py:4") {
		t.Fatalf("%+v", f)
	}
	if strings.Join(f.Flags, ",") != "deprecated,weak" {
		t.Errorf("flags = %v", f.Flags)
	}
}

func TestScanengImportQualifiedIdentifier(t *testing.T) {
	kb := scanengKB(t)
	cfg := func(value string, imports ...observe.Observation) []observe.Observation {
		obs := append([]observe.Observation{}, imports...)
		return append(obs, observe.Observation{Kind: observe.KindConfigKey, Lang: "go", File: "a/x.go", Line: 8, Col: 4, Function: "c",
			Symbol: "crypto/tls.Config.MinVersion", Value: value})
	}
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", cfg("tls.VersionTLS10", scanengImport("go", 3, "crypto/tls", ""))...))
	if f.Status != "resolved" || f.Algorithm != "TLS-1.0" || f.Evidence != "called" || f.Rule != "go-tls-min" {
		t.Fatalf("%+v", f)
	}
	// An aliased import qualifies the same way.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", cfg("t.VersionTLS10", scanengImport("go", 3, "crypto/tls", "t"))...))
	if f.Algorithm != "TLS-1.0" {
		t.Fatalf("aliased import: %+v", f)
	}
	// Without the import the identifier names nothing it can be proven to be.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", cfg("other.VersionTLS10")...))
	if f.Status != "unknown" {
		t.Fatalf("unbound qualifier: %+v", f)
	}
	// A string value is a whole name.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", cfg("TLSv1")...))
	if f.Algorithm != "TLS-1.0" {
		t.Fatalf("string value: %+v", f)
	}
}

func TestScanengEvidenceByLanguage(t *testing.T) {
	kb := scanengKB(t, scanengBind("conf-proto", "config", "nginx", "ssl_protocols", "key-agree", scanengFrom(0, "protocol"), ""))
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		observe.Observation{Kind: observe.KindConfigKey, Lang: "config", File: "n.conf", Line: 2, Symbol: "nginx.ssl_protocols", Value: "TLSv1"}))
	if f.Evidence != "called" {
		t.Fatalf("a setting in a config file is in use: %+v", f)
	}
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		observe.Observation{Kind: observe.KindConfigKey, Lang: "config", File: "n.conf.example", Line: 2, Symbol: "nginx.ssl_protocols", Value: "TLSv1"}))
	if f.Evidence != "mentioned" {
		t.Fatalf("a sample file only mentions a setting: %+v", f)
	}
}

func TestScanengTransformation(t *testing.T) {
	kb := scanengKB(t)
	one := func(s string) finding.Finding {
		return scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
			scanengCall("java", 13, 23, "m", "javax.crypto.Cipher.getInstance", "Cipher.getInstance(x)", scanengLit(s))))
	}
	f := one("AES/GCM/NoPadding") // whole alias, composite folds into one finding
	if f.Status != "resolved" || f.Algorithm != "AES" || f.Mode != "GCM" || f.Primitive != "ae" || f.Role != "encrypt" || f.Confidence != "high" {
		t.Errorf("gcm: %+v", f)
	}
	f = one("AES/ECB/PKCS5Padding")
	if f.Algorithm != "AES" || f.Mode != "ECB" || f.Primitive != "block-cipher" || strings.Join(f.Flags, ",") != "grover-reduced,weak" {
		t.Errorf("ecb: %+v", f)
	}
	f = one("DESede/CBC/PKCS5Padding") // parts resolved one by one
	if f.Algorithm != "3DES" || f.Mode != "CBC" || f.Padding != "PKCS5Padding" || f.Confidence != "high" {
		t.Errorf("parts: %+v", f)
	}
	f = one("AES/XYZ/NoPadding") // unknown mode: algorithm is still known, and the finding says so
	if f.Status != "resolved" || f.Algorithm != "AES" || f.Mode != "" || f.Confidence != "medium" || !strings.Contains(f.Detail, "mode is not recognised") {
		t.Errorf("unknown mode: %+v", f)
	}
	f = one("AES") // bare name: default applies
	if f.Status != "resolved" || f.Algorithm != "AES" || f.Mode != "" || f.Confidence != "medium" || !strings.Contains(f.Detail, "default") {
		t.Errorf("bare: %+v", f)
	}
	f = one("Foo/CBC/PKCS5Padding")
	if f.Status != "unknown" {
		t.Errorf("unknown algorithm: %+v", f)
	}
	// A folded concatenation resolves through the reader's Resolved value.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("java", 29, 23, "m", "javax.crypto.Cipher.getInstance", "Cipher.getInstance(...)",
			observe.Arg{Kind: observe.ArgExpression, Value: `"AES/" + MODE + "/PKCS5Padding"`, Resolved: "AES/ECB/PKCS5Padding", Provenance: "const MODE at x:10"})))
	if f.Algorithm != "AES" || f.Mode != "ECB" || !strings.Contains(f.Detail, "const MODE") {
		t.Errorf("concat: %+v", f)
	}
}

func TestScanengKeySizeFamilies(t *testing.T) {
	kb := scanengKB(t)
	// AES-256 is reported as the family AES with key_bits 256.
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("python", 4, 5, "f", "hashlib.new", "x", scanengLit("AES256"))))
	if f.Algorithm != "AES" || f.KeyBits != 256 {
		t.Errorf("%+v", f)
	}
	// SHA-256 stays SHA-256 (a child of SHA-2 without key sizes).
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("python", 4, 5, "f", "hashlib.new", "x", scanengLit("sha256"))))
	if f.Algorithm != "SHA-256" || f.KeyBits != 0 {
		t.Errorf("%+v", f)
	}
}

func TestScanengParams(t *testing.T) {
	kb := scanengKB(t)
	rsa := func(a observe.Arg) finding.Finding {
		return scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
			scanengCall("go", 47, 9, "rsaKeys", "crypto/rsa.GenerateKey", "rsa.GenerateKey(rand.Reader, n)", scanengIdent("rand.Reader"), a)))
	}
	if f := rsa(scanengNum("1024")); f.Algorithm != "RSA" || f.KeyBits != 1024 || f.Confidence != "high" || strings.Join(f.Flags, ",") != "quantum-vulnerable" {
		t.Errorf("literal: %+v", f)
	}
	if f := rsa(scanengConst("BITS", "3072", "const BITS at x.go:3")); f.KeyBits != 3072 {
		t.Errorf("constant: %+v", f)
	}
	f := rsa(scanengIdent("n")) // not readable: the algorithm stands, the size is not guessed
	if f.Status != "resolved" || f.KeyBits != 0 || f.Confidence != "medium" || !strings.Contains(f.Detail, "key-bits") || !strings.Contains(f.Detail, "n") {
		t.Errorf("unreadable size: %+v", f)
	}
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("python", 9, 12, "derive", "Crypto.Cipher.AES.new", "AES.new(32)", scanengNum("32"))))
	if f.KeyBits != 256 {
		t.Errorf("key-bytes: %+v", f)
	}
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("python", 9, 12, "derive", "hashlib.pbkdf2_hmac", "x", scanengLit("sha256"), scanengIdent("pw"), scanengIdent("salt"), scanengNum("600000"))))
	if f.Algorithm != "PBKDF2" || f.Hash != "SHA-256" || !strings.Contains(f.Detail, "iterations=600000") || f.Primitive != "kdf" {
		t.Errorf("pbkdf2: %+v", f)
	}
}

func TestScanengNestedCallArguments(t *testing.T) {
	kb := scanengKB(t)
	// ecdsa.GenerateKey(elliptic.P256(), rand.Reader): the curve is the nested call, and the
	// nested call is not reported a second time.
	fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 57, 9, "curve", "crypto/ecdsa.GenerateKey", "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", scanengExpr("elliptic.P256()"), scanengIdent("rand.Reader")),
		scanengCall("go", 57, 27, "curve", "crypto/elliptic.P256", "elliptic.P256()"))
	f := scanengOne(t, fs)
	if f.Algorithm != "ECDSA" || f.Curve != "P-256" || f.Primitive != "signature" {
		t.Errorf("%+v", f)
	}
	// The same nested call alone is reported.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", scanengCall("go", 3, 1, "g", "crypto/elliptic.P256", "elliptic.P256()")))
	if f.Algorithm != "P-256" {
		t.Errorf("standalone: %+v", f)
	}
	// Two identical nested expressions on one line are the same expression: both are consumed.
	fs = scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 53, 9, "oaep", "crypto/rsa.EncryptOAEP", "rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, m, nil)", scanengExpr("sha256.New()")),
		scanengCall("go", 53, 25, "oaep", "crypto/sha256.New", "sha256.New()"),
		scanengCall("go", 53, 45, "oaep", "crypto/sha256.New", "sha256.New()"))
	f = scanengOne(t, fs)
	if f.Algorithm != "RSA" || f.Padding != "RSAES-OAEP" || f.Hash != "SHA-256" {
		t.Errorf("oaep: %+v", f)
	}
	// An unresolvable nested call leaves the parameter unread, not guessed.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 53, 9, "oaep", "crypto/rsa.EncryptOAEP", "rsa.EncryptOAEP(h(), r)", scanengExpr("h()"))))
	if f.Hash != "" || f.Confidence != "medium" {
		t.Errorf("unresolved nested: %+v", f)
	}
}

func TestScanengCompositeDecomposition(t *testing.T) {
	kb := scanengKB(t)
	obs := scanengCall("java", 55, 26, "signer", "java.security.Signature.getInstance", "Signature.getInstance(...)", scanengLit("SHA256withRSA"))
	fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal", obs)
	if len(fs) != 2 {
		t.Fatalf("want two findings, got %+v", fs)
	}
	byAlg := map[string]finding.Finding{}
	for _, f := range fs {
		byAlg[f.Algorithm] = f
	}
	rsa, sha := byAlg["RSA"], byAlg["SHA-256"]
	if rsa.Role != "sign" || rsa.Hash != "SHA-256" || rsa.Primitive != "signature" || rsa.Line != 55 || !strings.Contains(rsa.Detail, "SHA256withRSA") ||
		strings.Join(rsa.Flags, ",") != "quantum-vulnerable" {
		t.Errorf("rsa part: %+v", rsa)
	}
	if sha.Role != "hash" || sha.Primitive != "hash" || sha.Line != 55 {
		t.Errorf("hash part: %+v", sha)
	}
	fs = scanengMatch(t, kb, scan.MatchOptions{Composite: scan.CompositePrimary}, "normal", obs)
	if f := scanengOne(t, fs); f.Algorithm != "RSA" || f.Hash != "SHA-256" {
		t.Errorf("primary only: %+v", f)
	}
	// A mac that lists its hash is one finding with the hash recorded.
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("python", 20, 5, "signed", "jwt.encode", "jwt.encode(p, k, algorithm=HS256)", scanengLit("HS256"))))
	if f.Algorithm != "HMAC-SHA-256" || f.Hash != "SHA-256" || f.Primitive != "mac" || f.Role != "mac" {
		t.Errorf("hmac: %+v", f)
	}
}

func TestScanengModeCorrelation(t *testing.T) {
	kb := scanengKB(t)
	// aes.NewCipher then cipher.NewGCM in one function is one finding at the mode's line.
	fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 21, 10, "gcm", "crypto/aes.NewCipher", "aes.NewCipher(key)", scanengIdent("key")),
		scanengCall("go", 22, 10, "gcm", "crypto/cipher.NewGCM", "cipher.NewGCM(b)", scanengIdent("b")))
	f := scanengOne(t, fs)
	if f.Algorithm != "AES" || f.Mode != "GCM" || f.Line != 22 || f.Primitive != "ae" || f.Confidence != "medium" || !strings.Contains(f.Detail, "line 21") {
		t.Errorf("gcm: %+v", f)
	}
	// A cipher that no mode takes stays a finding of its own.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 32, 10, "byHand", "crypto/aes.NewCipher", "aes.NewCipher(key)", scanengIdent("key"))))
	if f.Algorithm != "AES" || f.Mode != "" {
		t.Errorf("lone cipher: %+v", f)
	}
	// A mode without a cipher in its function is unknown, not guessed; a cipher
	// created in another function does not count.
	fs = scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 40, 10, "other", "crypto/cipher.NewCBCEncrypter", "cipher.NewCBCEncrypter(b, iv)", scanengIdent("b"), scanengIdent("iv")),
		scanengCall("go", 10, 10, "elsewhere", "crypto/aes.NewCipher", "aes.NewCipher(key)", scanengIdent("key")))
	if len(fs) != 2 {
		t.Fatalf("%+v", fs)
	}
	for _, x := range fs {
		switch x.Line {
		case 40:
			if x.Status != "unknown" || x.Algorithm != "" || x.Mode != "" || !strings.Contains(x.Detail, "CBC") {
				t.Errorf("mode without cipher: %+v", x)
			}
		case 10:
			if x.Status != "resolved" || x.Algorithm != "AES" || x.Mode != "" {
				t.Errorf("cipher in another function: %+v", x)
			}
		}
	}
	// Two different ciphers in reach: ambiguous with both candidates.
	fs = scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 5, 1, "both", "crypto/aes.NewCipher", "aes.NewCipher(k)", scanengIdent("k")),
		scanengCall("go", 6, 1, "both", "crypto/des.NewCipher", "des.NewCipher(k)", scanengIdent("k")),
		scanengCall("go", 7, 1, "both", "crypto/cipher.NewCBCEncrypter", "cipher.NewCBCEncrypter(b, iv)", scanengIdent("b"), scanengIdent("iv")))
	var amb *finding.Finding
	for i := range fs {
		if fs[i].Status == "ambiguous" {
			amb = &fs[i]
		}
	}
	if amb == nil || len(amb.Candidates) != 2 || amb.Algorithm != "" || amb.Candidates[0].Mode != "CBC" || amb.Line != 7 {
		t.Fatalf("want an ambiguous mode finding, got %+v", fs)
	}
	algs := map[string]bool{amb.Candidates[0].Algorithm: true, amb.Candidates[1].Algorithm: true}
	if !algs["AES"] || !algs["3DES"] || len(fs) != 3 {
		t.Errorf("candidates %+v, findings %d (ciphers must stay reported)", amb.Candidates, len(fs))
	}
}

func TestScanengAmbiguousLibraries(t *testing.T) {
	kb := scanengKB(t)
	call := scanengCall("java", 9, 5, "m", "Cipher.getInstance", "Cipher.getInstance(\"AES/GCM/NoPadding\")", scanengLit("AES/GCM/NoPadding"))
	// One wildcard import: the name belongs to javax.crypto.
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", scanengImport("java", 2, "javax.crypto.*", ""), call))
	if f.Status != "resolved" || f.Algorithm != "AES" || f.Mode != "GCM" {
		t.Errorf("single wildcard: %+v", f)
	}
	// Two wildcard imports that both export Cipher: ambiguous, both answers listed.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengImport("java", 2, "javax.crypto.*", ""), scanengImport("java", 3, "org.other.*", ""), call))
	if f.Status != "ambiguous" || len(f.Candidates) != 2 || f.Algorithm != "" || f.Confidence != "low" {
		t.Errorf("two wildcards: %+v", f)
	}
	// No import at all: nothing to go on, no finding.
	if fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal", call); len(fs) != 0 {
		t.Errorf("unqualified without import: %+v", fs)
	}
	// java.lang is implicit.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", scanengCall("java", 4, 5, "m", "Fake.digest", "Fake.digest()")))
	if f.Algorithm != "MD5" {
		t.Errorf("implicit java.lang: %+v", f)
	}
}

func TestScanengCompositeLiteralDoesNotDoubleReport(t *testing.T) {
	// A binding on the field: the config-key reports, the literal's call does not (it has no binding).
	kb := scanengKB(t)
	lit := scanengCall("go", 65, 9, "tlsConfig", "crypto/tls.Config", "tls.Config{...}",
		observe.Arg{Kind: observe.ArgIdentifier, Value: "tls.VersionTLS10", Name: "MinVersion"})
	key := observe.Observation{Kind: observe.KindConfigKey, Lang: "go", File: "a/x.go", Line: 65, Col: 47, Function: "tlsConfig",
		Symbol: "crypto/tls.Config.MinVersion", Value: "tls.VersionTLS10"}
	imp := scanengImport("go", 3, "crypto/tls", "")
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", imp, lit, key))
	if f.Algorithm != "TLS-1.0" {
		t.Errorf("%+v", f)
	}
	// A binding on the call as well: the call wins, the field is not reported again.
	kb2 := scanengKB(t, scanengBind("go-tls-config", "go", "crypto/tls", "Config", "key-agree", scanengEntity("TLS-1.0"), ""))
	f = scanengOne(t, scanengMatch(t, kb2, scan.MatchOptions{}, "normal", imp, lit, key))
	if f.Rule != "go-tls-config" {
		t.Errorf("call must win: %+v", f)
	}
}

func TestScanengContextTags(t *testing.T) {
	kb := scanengKB(t)
	obs := scanengCall("go", 7, 6, "f", "crypto/md5.Sum", "md5.Sum(d)", scanengIdent("d"))
	for tag, want := range map[string]string{"normal": "security", "test": "test", "vendored": "vendored", "": "security"} {
		if f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, tag, obs)); f.Context != want {
			t.Errorf("tag %q: context %q, want %q", tag, f.Context, want)
		}
	}
}

func TestScanengDedupe(t *testing.T) {
	kb := scanengKB(t)
	o := scanengCall("go", 7, 6, "f", "crypto/md5.Sum", "md5.Sum(d)", scanengIdent("d"))
	if fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal", o, o); len(fs) != 1 {
		t.Errorf("the same use twice is one finding: %+v", fs)
	}
	o2 := o
	o2.Col = 30
	if fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal", o, o2); len(fs) != 2 {
		t.Errorf("two calls on one line are two findings: %+v", fs)
	}
}

func TestScanengMentions(t *testing.T) {
	kb := scanengKB(t)
	obs := []observe.Observation{
		{Kind: observe.KindLiteral, Lang: "go", File: "a/x.go", Line: 9, Value: "md5"},
		{Kind: observe.KindLiteral, Lang: "go", File: "a/x.go", Line: 10, Value: "md5 and sha1 were removed"},
		{Kind: observe.KindConstant, Lang: "go", File: "a/x.go", Line: 11, Symbol: "ALGO", Value: "SHA256"},
		{Kind: observe.KindDependency, Lang: "manifest", File: "a/x.go", Line: 12, Symbol: "HMAC", Value: "1.0"},
	}
	if fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal", obs...); len(fs) != 1 || fs[0].Rule != "mention.dependency" || fs[0].Evidence != "mentioned" {
		t.Fatalf("only manifest dependency presence is reported by default: %+v", fs)
	}
	fs := scanengMatch(t, kb, scan.MatchOptions{Mentions: true}, "normal", obs...)
	if len(fs) != 3 {
		t.Fatalf("want 3 mentions (the sentence is not a name), got %+v", fs)
	}
	for _, f := range fs {
		if f.Evidence != "mentioned" || f.Confidence != "low" || !strings.HasPrefix(f.Rule, "mention.") {
			t.Errorf("%+v", f)
		}
	}
}

func TestScanengFingerprintSurvivesLineMoves(t *testing.T) {
	kb := scanengKB(t)
	mk := func(shift int, fn string) []finding.Finding {
		fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal",
			scanengCall("go", 40+shift, 6, fn, "crypto/md5.Sum", "md5.Sum(d)", scanengIdent("d")),
			scanengCall("go", 41+shift, 6, fn, "crypto/md5.Sum", "md5.Sum(e)", scanengIdent("e")),
			scanengCall("go", 42+shift, 6, fn, "crypto/rsa.GenerateKey", "x", scanengIdent("r"), scanengNum("1024")))
		finding.Finalize(fs)
		return fs
	}
	a, b := mk(0, "hashes"), mk(25, "hashes")
	if len(a) != 3 || len(b) != 3 {
		t.Fatal(len(a), len(b))
	}
	seen := map[string]bool{}
	for i := range a {
		if a[i].Fingerprint != b[i].Fingerprint || a[i].Fingerprint == "" {
			t.Errorf("fingerprint changed with the line: %s vs %s", a[i].Fingerprint, b[i].Fingerprint)
		}
		if seen[a[i].Fingerprint] {
			t.Errorf("two findings share a fingerprint: %+v", a[i])
		}
		seen[a[i].Fingerprint] = true
	}
	c := mk(0, "renamed")
	if c[0].Fingerprint == a[0].Fingerprint {
		t.Error("a renamed function is a different finding")
	}
}

func TestScanengImportGate(t *testing.T) {
	kb := scanengKB(t)
	call := scanengCall("python", 5, 1, "f", "hashlib.new", "hashlib.new(\"md5\")", scanengLit("sha1"))
	// A name spelled like a library without importing it is a variable, not the library.
	if fs := scanengMatchRaw(t, kb, scan.MatchOptions{}, "normal", call); len(fs) != 0 {
		t.Fatalf("no import: %+v", fs)
	}
	for _, imp := range []string{"hashlib", "hashlib.new"} {
		if f := scanengOne(t, scanengMatchRaw(t, kb, scan.MatchOptions{}, "normal", scanengImport("python", 1, imp, ""), call)); f.Algorithm != "SHA-1" {
			t.Errorf("import %s: %+v", imp, f)
		}
	}
	// An import of a different library does not cover it.
	if fs := scanengMatchRaw(t, kb, scan.MatchOptions{}, "normal", scanengImport("python", 1, "hashlibx", ""), call); len(fs) != 0 {
		t.Errorf("hashlibx: %+v", fs)
	}
	// Java is not gated: a fully qualified name written in the source is a legitimate call.
	jc := scanengCall("java", 3, 1, "m", "java.security.Signature.getInstance", "x", scanengLit("SHA256withRSA"))
	if fs := scanengMatchRaw(t, kb, scan.MatchOptions{}, "normal", jc); len(fs) != 2 {
		t.Errorf("java without import: %+v", fs)
	}
}

func TestScanengSharedSymbolAcrossLibraries(t *testing.T) {
	// pycrypto and pycryptodome both bind Crypto.Cipher.AES.new. The same answer
	// is one finding; different answers are ambiguous, never a silent pick.
	const sym = "Crypto.Cipher.AES.new"
	same := scanengKB(t,
		scanengBindSym("py-aes-old", "python", "pycrypto", sym, "encrypt", scanengEntity("AES"), ""),
		scanengBindSym("py-aes-mod", "python", "pycryptodome", sym, "encrypt", scanengEntity("AES"), ""))
	call := scanengCall("python", 5, 1, "f", sym, "AES.new(k)", scanengIdent("k"))
	if f := scanengOne(t, scanengMatch(t, same, scan.MatchOptions{}, "normal", call)); f.Status != "resolved" || f.Algorithm != "AES" {
		t.Errorf("same answer: %+v", f)
	}
	diff := scanengKB(t,
		scanengBindSym("py-aes-old", "python", "pycrypto", sym, "encrypt", scanengEntity("AES"), ""),
		scanengBindSym("py-aes-mod", "python", "pycryptodome", sym, "encrypt", scanengEntity("3DES"), ""))
	if f := scanengOne(t, scanengMatch(t, diff, scan.MatchOptions{}, "normal", call)); f.Status != "ambiguous" || len(f.Candidates) != 2 {
		t.Errorf("different answers: %+v", f)
	}
}

func TestScanengImportMentions(t *testing.T) {
	kb := scanengKB(t, scanengBindSym("go-md5-import", "go", "crypto/md5", "crypto/md5", "hash", scanengEntity("MD5"), ""))
	imp := scanengImport("go", 3, "crypto/md5", "")
	if fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal", imp); len(fs) != 0 {
		t.Fatalf("an import is not reported unless mentions are on: %+v", fs)
	}
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{Mentions: true}, "normal", imp))
	if f.Evidence != "mentioned" || f.Algorithm != "MD5" || f.Rule != "go-md5-import" {
		t.Errorf("%+v", f)
	}
}

func TestScanengKeywordArguments(t *testing.T) {
	kb := scanengKB(t,
		scanengBind("py-rsa-kw", "python", "cryptography.hazmat", "rsa.generate_private_key", "encrypt", scanengEntity("RSA"),
			`{"arg":1,"name":"key_size","as":"key-bits"}`),
		scanengBind("py-rsa-kwonly", "python", "cryptography.hazmat", "rsa.generate_key_kw", "encrypt", scanengEntity("RSA"),
			`{"arg":-1,"name":"key_size","as":"key-bits"}`),
		scanengBind("py-name-kw", "python", "hashlib", "named", "hash", `"entity_from":{"arg":-1,"name":"algorithm","parse":"name"}`, ""))
	kw := func(name, v string) observe.Arg {
		a := scanengNum(v)
		a.Name = name
		return a
	}
	rsa := func(sym string, args ...observe.Arg) finding.Finding {
		return scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
			scanengCall("python", 4, 1, "f", sym, "x", args...)))
	}
	// positional, keyword, and a keyword in the wrong position all read the size.
	if f := rsa("cryptography.hazmat.rsa.generate_private_key", scanengNum("65537"), scanengNum("1024")); f.KeyBits != 1024 {
		t.Errorf("positional: %+v", f)
	}
	if f := rsa("cryptography.hazmat.rsa.generate_private_key", kw("public_exponent", "65537"), kw("key_size", "2048")); f.KeyBits != 2048 {
		t.Errorf("keyword: %+v", f)
	}
	// A keyword-only rule never reads a positional argument.
	if f := rsa("cryptography.hazmat.rsa.generate_key_kw", scanengNum("1024")); f.KeyBits != 0 {
		t.Errorf("keyword-only read a positional argument: %+v", f)
	}
	if f := rsa("cryptography.hazmat.rsa.generate_key_kw", kw("key_size", "4096")); f.KeyBits != 4096 {
		t.Errorf("keyword-only: %+v", f)
	}
	// entity_from by keyword.
	a := scanengLit("SHA-256")
	a.Name = "algorithm"
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", scanengCall("python", 4, 1, "f", "hashlib.named", "x", a)))
	if f.Algorithm != "SHA-256" {
		t.Errorf("entity_from keyword: %+v", f)
	}
	// ... and an absent keyword is unknown, not a guess.
	f = scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", scanengCall("python", 4, 1, "f", "hashlib.named", "x", scanengLit("SHA-256"))))
	if f.Status != "unknown" {
		t.Errorf("absent keyword: %+v", f)
	}
}

func TestScanengParamsOnlyRefinesEarlierUse(t *testing.T) {
	kb := scanengKB(t,
		scanengBind("java-kpg-get", "java", "java.security", "KeyPairGenerator.getInstance", "encrypt", scanengFrom(0, "name"), ""),
		scanengBind("java-kpg-init", "java", "java.security", "KeyPairGenerator.initialize", "encrypt", `"params_only":true`, scanengParam(0, "key-bits", "")))
	get := func(line int, fn, alg string) observe.Observation {
		return scanengCall("java", line, 10, fn, "java.security.KeyPairGenerator.getInstance", "KeyPairGenerator.getInstance(...)", scanengLit(alg))
	}
	init := func(line int, fn string, a observe.Arg) observe.Observation {
		return scanengCall("java", line, 10, fn, "java.security.KeyPairGenerator.initialize", "g.initialize(...)", a)
	}
	// One earlier use in the same function: one finding, at the refining line, with the size.
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal", get(3, "f", "RSA"), init(4, "f", scanengNum("1024"))))
	if f.Algorithm != "RSA" || f.KeyBits != 1024 || f.Line != 4 || f.Status != "resolved" || f.Confidence == "high" || !strings.Contains(f.Detail, "line 3") {
		t.Errorf("refined: %+v", f)
	}
	// Nothing to refine in this function: unknown. The one in another function does not count.
	fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal", get(3, "other", "RSA"), init(9, "f", scanengNum("1024")))
	if len(fs) != 2 {
		t.Fatalf("%+v", fs)
	}
	for _, x := range fs {
		if x.Line == 9 && (x.Status != "unknown" || x.Algorithm != "") {
			t.Errorf("no earlier use: %+v", x)
		}
		if x.Line == 3 && (x.Algorithm != "RSA" || x.KeyBits != 0) {
			t.Errorf("other function: %+v", x)
		}
	}
	// Two different algorithms in reach: ambiguous, both kept as candidates.
	fs = scanengMatch(t, kb, scan.MatchOptions{}, "normal", get(3, "f", "RSA"), get(4, "f", "ECC"), init(5, "f", scanengNum("256")))
	var amb *finding.Finding
	for i := range fs {
		if fs[i].Status == "ambiguous" {
			amb = &fs[i]
		}
	}
	if amb == nil || len(amb.Candidates) != 2 || amb.Line != 5 {
		t.Errorf("ambiguous refine: %+v", fs)
	}
}

func TestScanengDefaultMode(t *testing.T) {
	kb := scanengKB(t,
		scanengBind("java-cipher-dm", "java", "javax.crypto.dm", "Cipher.getInstance", "encrypt",
			scanengFrom(0, "transformation")+`,"default_mode":"ECB"`, ""))
	run := func(s string) finding.Finding {
		return scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
			scanengCall("java", 5, 1, "f", "javax.crypto.dm.Cipher.getInstance", "Cipher.getInstance(...)", scanengLit(s))))
	}
	// A bare algorithm name takes the library's default mode, and says so.
	f := run("AES")
	if f.Algorithm != "AES" || f.Mode != "ECB" || !strings.Contains(f.Detail, "default") {
		t.Errorf("bare: %+v", f)
	}
	// A stated mode is never replaced.
	if f := run("AES/GCM/NoPadding"); f.Mode != "GCM" {
		t.Errorf("stated mode: %+v", f)
	}
	// A bare name that is not a block cipher gets no mode.
	if f := run("SHA-256"); f.Mode != "" {
		t.Errorf("non-cipher: %+v", f)
	}
}

func TestScanengEntityCandidates(t *testing.T) {
	kb := scanengKB(t,
		scanengBind("py-ec-gen", "python", "cryptography.hazmat", "ec.generate_private_key", "sign",
			`"entity_candidates":["ECDSA","ECC"]`, scanengParam(0, "curve", "curve")))
	f := scanengOne(t, scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("python", 4, 1, "f", "cryptography.hazmat.ec.generate_private_key", "x", scanengLit("secp256r1"))))
	if f.Status != "ambiguous" || len(f.Candidates) != 2 || f.Algorithm != "" || f.Confidence != "low" {
		t.Fatalf("%+v", f)
	}
	for _, c := range f.Candidates {
		if c.Curve != "P-256" {
			t.Errorf("the curve belongs to every candidate: %+v", c)
		}
	}
}

func TestScanengAbsorbRestatedCall(t *testing.T) {
	kb := scanengKB(t)
	// md5.Sum(md5.Sum(x)[:]): the inner call restates the use the outer reports.
	fs := scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 7, 5, "f", "crypto/md5.Sum", "md5.Sum(md5.Sum(x)[:])", scanengExpr("md5.Sum(x)[:]")),
		scanengCall("go", 7, 14, "f", "crypto/md5.Sum", "md5.Sum(x)", scanengIdent("x")))
	if f := scanengOne(t, fs); f.Algorithm != "MD5" || f.Col != 5 {
		t.Errorf("%+v", f)
	}
	// The same call on a different line of another function is a separate use.
	fs = scanengMatch(t, kb, scan.MatchOptions{}, "normal",
		scanengCall("go", 7, 5, "f", "crypto/md5.Sum", "md5.Sum(md5.Sum(x)[:])", scanengExpr("md5.Sum(x)[:]")),
		scanengCall("go", 9, 5, "g", "crypto/md5.Sum", "md5.Sum(x)", scanengIdent("x")))
	if len(fs) != 2 {
		t.Errorf("separate uses: %+v", fs)
	}
}
