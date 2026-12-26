package core_test

import (
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

const observeDir = "../../internal/core/observe"

// observeNonTestFiles returns the non-test .go files of the observe package.
func observeNonTestFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(observeDir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files found in %s (err %v)", observeDir, err)
	}
	var out []string
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	return out
}

// The model package must stay standard-library only: no module path (a dot in
// the first element) and no encrypinv/ import either, so it can never pull in
// the knowledge base and never grow algorithm data through a side door.
func TestObserveImportsOnlyTheStandardLibrary(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	for _, name := range observeNonTestFiles(t) {
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			first, _, _ := strings.Cut(p, "/")
			if strings.Contains(first, ".") || first == "encrypinv" {
				t.Errorf("%s imports %q: observe may import only the standard library", filepath.Base(name), p)
			}
		}
	}
}

// observeAlgorithmWords are names a reader or the model must never contain in code:
// identifiers or string literals. Comments are exempt (documentation may give
// examples). The list is not the knowledge base; it is a tripwire.
var observeAlgorithmWords = map[string]bool{
	"aes": true, "des": true, "3des": true, "rsa": true, "dsa": true, "ecdsa": true, "ecdh": true, "ed25519": true,
	"x25519": true, "md2": true, "md4": true, "md5": true, "sha": true, "sha1": true, "sha2": true, "sha3": true,
	"sha256": true, "sha384": true, "sha512": true, "hmac": true, "pbkdf2": true, "bcrypt": true, "scrypt": true,
	"argon2": true, "rc2": true, "rc4": true, "blowfish": true, "chacha": true, "chacha20": true, "poly1305": true,
	"gcm": true, "ccm": true, "cbc": true, "ecb": true, "ctr": true, "kyber": true, "dilithium": true, "sphincs": true,
	"mlkem": true, "mldsa": true, "camellia": true, "twofish": true, "serpent": true, "ripemd": true, "whirlpool": true,
}

// observeSplitWords splits an identifier or string into lowercase words at
// non-alphanumerics and at lower-to-upper camel boundaries, keeping digits
// attached ("SHA256" -> "sha256", "getMD5Sum" -> "get", "md5", "sum").
func observeSplitWords(s string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && i > 0 && (unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1]) ||
			(unicode.IsUpper(rs[i-1]) && i+1 < len(rs) && unicode.IsLower(rs[i+1]))):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return words
}

// observeScanForAlgorithmWords reports every identifier or string literal in src that
// contains an algorithm word.
func observeScanForAlgorithmWords(name string, src []byte) []string {
	var found []string
	fset := token.NewFileSet()
	file := fset.AddFile(name, fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, 0) // mode 0: comments are skipped
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok != token.IDENT && tok != token.STRING {
			continue
		}
		text := lit
		if tok == token.STRING {
			if u, err := strconv.Unquote(lit); err == nil {
				text = u
			}
		}
		for _, w := range observeSplitWords(text) {
			if observeAlgorithmWords[w] {
				found = append(found, fset.Position(pos).String()+": "+strconv.Quote(text)+" contains "+w)
			}
		}
	}
	return found
}

func TestObserveHoldsNoAlgorithmKnowledge(t *testing.T) {
	t.Parallel()
	for _, name := range observeNonTestFiles(t) {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range observeScanForAlgorithmWords(filepath.Base(name), src) {
			t.Errorf("algorithm knowledge in observe code: %s", f)
		}
	}
}

// The tripwire itself must catch what it claims to catch and ignore comments.
func TestObserveAlgorithmTripwireWorks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		src  string
		want int
	}{
		{"identifier", "package p\nvar useMD5 = 1\n", 1},
		{"string literal", "package p\nvar s = \"AES/ECB/PKCS5Padding\"\n", 2},
		{"camel boundary", "package p\nfunc getSHA256Sum() {}\n", 1},
		{"comment is exempt", "package p\n// AES RSA MD5\n/* sha256 */\nvar ok = 1\n", 0},
		{"whole word only", "package p\nvar description, desktop, shapes = 1, 2, 3\n", 0},
		{"plain words", "package p\nvar kind, symbol, value = 1, 2, 3\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := observeScanForAlgorithmWords("x.go", []byte(tt.src)); len(got) != tt.want {
				t.Errorf("found %d (%v), want %d", len(got), got, tt.want)
			}
		})
	}
}
