package core_test

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/python"
)

// ---- helpers --------------------------------------------------------------

func pyreaderRead(t testing.TB, path, src string) []observe.Observation {
	t.Helper()
	obs, err := observe.Checked(python.New()).Read(context.Background(), observe.File{Path: path, Lang: "python", Content: []byte(src)})
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return obs
}

func pyreaderCalls(obs []observe.Observation) []observe.Observation {
	var out []observe.Observation
	for _, o := range obs {
		if o.Kind == observe.KindCall {
			out = append(out, o)
		}
	}
	return out
}

func pyreaderKind(obs []observe.Observation, k observe.Kind) []observe.Observation {
	var out []observe.Observation
	for _, o := range obs {
		if o.Kind == k {
			out = append(out, o)
		}
	}
	return out
}

// pyreaderSymbols lists the symbols of all calls in order.
func pyreaderSymbols(obs []observe.Observation) []string {
	var out []string
	for _, o := range pyreaderCalls(obs) {
		out = append(out, o.Symbol)
	}
	return out
}

func pyreaderCall(t testing.TB, obs []observe.Observation, symbol string) observe.Observation {
	t.Helper()
	for _, o := range obs {
		if o.Kind == observe.KindCall && o.Symbol == symbol {
			return o
		}
	}
	t.Fatalf("no call %q in %v", symbol, pyreaderSymbols(obs))
	return observe.Observation{}
}

func pyreaderHas(obs []observe.Observation, k observe.Kind, symbol, value string) bool {
	for _, o := range obs {
		if o.Kind == k && (symbol == "" || o.Symbol == symbol) && (value == "" || o.Value == value) {
			return true
		}
	}
	return false
}

// ---- corpus ---------------------------------------------------------------

func pyreaderCorpusDir(t testing.TB) string {
	t.Helper()
	dir := os.Getenv("ENCRYP_TEST_REPOS")
	if dir == "" {
		dir = os.Getenv("ENCRYP_CORPUS")
	}
	if dir == "" {
		dir = filepath.Join("..", "..", "_workspace", "test_repos")
	}
	dir = filepath.Join(dir, "python")
	if st, err := os.Stat(filepath.Join(dir, "ground_truth.jsonl")); err != nil || st.IsDir() {
		t.Skipf("Python corpus not found at %s (set ENCRYP_TEST_REPOS)", dir)
	}
	return dir
}

type pyreaderTruth struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function"`
	Category string `json:"category"`
}

func pyreaderLoadTruth(t testing.TB, dir string) []pyreaderTruth {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "ground_truth.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []pyreaderTruth
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var c pyreaderTruth
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// pyreaderArgWant is one expected argument. Empty fields are not checked,
// except that Resolved is always compared when ResolvedSet is true.
type pyreaderArgWant struct {
	Kind        observe.ArgKind
	Value       string
	Name        string
	LitType     observe.LitType
	Resolved    string
	ResolvedSet bool
	Prov        string
}

type pyreaderWant struct {
	Symbol string
	Args   []pyreaderArgWant // nil: arguments not checked; empty non-nil slice: no arguments
}

const (
	pyCrypto = "cryptography.hazmat.primitives."
)

func pyreaderLit(v string) pyreaderArgWant {
	return pyreaderArgWant{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: v}
}
func pyreaderNum(name, v string) pyreaderArgWant {
	return pyreaderArgWant{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: v, Name: name}
}
func pyreaderID(v string) pyreaderArgWant {
	return pyreaderArgWant{Kind: observe.ArgIdentifier, Value: v}
}

// pyreaderExpect holds what each labelled corpus case must produce, keyed by
// case id. The cases whose label sits on a def line are listed in
// pyreaderDefLine instead.
var pyreaderExpect = map[string]pyreaderWant{
	"py-aes-ecb":       {pyCrypto + "ciphers.modes.ECB", []pyreaderArgWant{}},
	"py-aes-gcm":       {pyCrypto + "ciphers.modes.GCM", []pyreaderArgWant{pyreaderID("iv")}},
	"py-aes-cbc":       {pyCrypto + "ciphers.modes.CBC", []pyreaderArgWant{pyreaderID("iv")}},
	"py-md5-security":  {"hashlib.md5", []pyreaderArgWant{pyreaderID("pw")}},
	"py-md5-cache-key": {"hashlib.md5", []pyreaderArgWant{pyreaderID("blob")}},
	"py-sha256":        {"hashlib.sha256", []pyreaderArgWant{pyreaderID("data")}},
	"py-sha3-256":      {"hashlib.sha3_256", []pyreaderArgWant{pyreaderID("data")}},
	"py-sha1-constant": {"hashlib.new", []pyreaderArgWant{
		{Kind: observe.ArgIdentifier, Value: "LEGACY_ALGO", Resolved: "sha1", ResolvedSet: true, Prov: "const LEGACY_ALGO at app/hashes.py:4"},
		pyreaderID("data"),
	}},
	"py-sha512-256": {"hashlib.new", []pyreaderArgWant{pyreaderLit("sha512_256"), pyreaderID("data")}},
	"py-rsa-1024": {pyCrypto + "asymmetric.rsa.generate_private_key", []pyreaderArgWant{
		pyreaderNum("public_exponent", "65537"), pyreaderNum("key_size", "1024")}},
	"py-rsa-2048": {pyCrypto + "asymmetric.rsa.generate_private_key", []pyreaderArgWant{
		pyreaderNum("public_exponent", "65537"), pyreaderNum("key_size", "2048")}},
	"py-rsa-pkcs1v15": {pyCrypto + "asymmetric.padding.PKCS1v15", []pyreaderArgWant{}},
	"py-rsa-oaep": {pyCrypto + "asymmetric.padding.OAEP", []pyreaderArgWant{
		{Kind: observe.ArgExpression, Name: "mgf", Value: "padding.MGF1(hashes.SHA256())"},
		{Kind: observe.ArgExpression, Name: "algorithm", Value: "hashes.SHA256()"},
		{Kind: observe.ArgLiteral, LitType: observe.LitNull, Name: "label", Value: "None"},
	}},
	"py-ec-p256": {pyCrypto + "asymmetric.ec.generate_private_key", []pyreaderArgWant{
		{Kind: observe.ArgExpression, Value: "ec.SECP256R1()"}}},
	"py-pbkdf2": {"hashlib.pbkdf2_hmac", []pyreaderArgWant{
		pyreaderLit("sha256"), pyreaderID("pw"), pyreaderID("salt"), pyreaderNum("", "600000")}},
	"py-bcrypt":      {"bcrypt.hashpw", []pyreaderArgWant{pyreaderID("pw"), {Kind: observe.ArgExpression, Value: "bcrypt.gensalt()"}}},
	"py-weak-rng":    {"random.random", []pyreaderArgWant{}},
	"py-secure-rng":  {"secrets.token_bytes", []pyreaderArgWant{pyreaderNum("", "32")}},
	"py-ml-kem":      {"oqs.KeyEncapsulation", []pyreaderArgWant{pyreaderLit("ML-KEM-768")}},
	"py-ml-dsa":      {"oqs.Signature", []pyreaderArgWant{pyreaderLit("ML-DSA-65")}},
	"py-wrapper-md5": {"digest_with", []pyreaderArgWant{pyreaderLit("md5"), pyreaderID("data")}},
	"py-env-algo":    {"hashlib.new", []pyreaderArgWant{{Kind: observe.ArgIdentifier, Value: "algo", ResolvedSet: true}, pyreaderID("data")}},
	"py-http-no-verify": {"requests.get", []pyreaderArgWant{
		pyreaderLit("http://example.invalid/data"),
		{Kind: observe.ArgLiteral, LitType: observe.LitBool, Name: "verify", Value: "False"}}},
	"py-tls10": {"ssl.SSLContext", []pyreaderArgWant{pyreaderID("ssl.PROTOCOL_TLSv1")}},
	"py-jwt-none": {"jwt.encode", []pyreaderArgWant{pyreaderID("payload"), pyreaderID("key"),
		{Kind: observe.ArgLiteral, LitType: observe.LitString, Name: "algorithm", Value: "none"}}},
	"py-jwt-hs256": {"jwt.encode", []pyreaderArgWant{pyreaderID("payload"), pyreaderID("key"),
		{Kind: observe.ArgLiteral, LitType: observe.LitString, Name: "algorithm", Value: "HS256"}}},
	"py-vendored-sha1": {"hashlib.sha1", []pyreaderArgWant{pyreaderID("data")}},
	"py-test-md5": {"hashlib.md5", []pyreaderArgWant{
		{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: "abc"}}},
}

func pyreaderCheckArgs(t *testing.T, id string, got []observe.Arg, want []pyreaderArgWant) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %d args %+v, want %d", id, len(got), got, len(want))
		return
	}
	for i, w := range want {
		g := got[i]
		if w.Kind != "" && g.Kind != w.Kind {
			t.Errorf("%s arg %d: kind %q, want %q (%+v)", id, i, g.Kind, w.Kind, g)
		}
		if w.Value != "" && g.Value != w.Value {
			t.Errorf("%s arg %d: value %q, want %q", id, i, g.Value, w.Value)
		}
		if g.Name != w.Name {
			t.Errorf("%s arg %d: name %q, want %q", id, i, g.Name, w.Name)
		}
		if w.LitType != "" && g.LitType != w.LitType {
			t.Errorf("%s arg %d: lit type %q, want %q", id, i, g.LitType, w.LitType)
		}
		if w.ResolvedSet && g.Resolved != w.Resolved {
			t.Errorf("%s arg %d: resolved %q, want %q", id, i, g.Resolved, w.Resolved)
		}
		if w.Prov != "" && g.Provenance != w.Prov {
			t.Errorf("%s arg %d: provenance %q, want %q", id, i, g.Provenance, w.Prov)
		}
	}
}

func pyreaderReadFile(t testing.TB, dir, rel string) []observe.Observation {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return pyreaderRead(t, rel, string(b))
}

// Every TP/UNK case has an observation of kind call at its labelled line with
// the expected symbol and arguments. Cases whose labelled line is a def header
// (hand-written algorithms, no call there) are checked by the weaker rule that
// the labelled function holds observations; see report.md (observe gap).
func TestPyreaderCorpusPositives(t *testing.T) {
	dir := pyreaderCorpusDir(t)
	truth := pyreaderLoadTruth(t, dir)
	cache := map[string][]observe.Observation{}
	covered, total, weak := 0, 0, 0
	for _, c := range truth {
		if c.Label == "TN" {
			continue
		}
		total++
		obs, ok := cache[c.File]
		if !ok {
			obs = pyreaderReadFile(t, dir, c.File)
			cache[c.File] = obs
		}
		want, ok := pyreaderExpect[c.ID]
		if !ok {
			// a def-line case: the label sits on a function header
			src, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(c.File)))
			lines := strings.Split(string(src), "\n")
			if c.Line > len(lines) || !strings.HasPrefix(strings.TrimSpace(lines[c.Line-1]), "def ") {
				t.Errorf("%s: no expectation and the labelled line is not a def header", c.ID)
				continue
			}
			n := 0
			for _, o := range obs {
				if o.Function == c.Function && o.Line > c.Line && (o.Kind == observe.KindCall || o.Kind == observe.KindLiteral) {
					n++
				}
			}
			if n == 0 {
				t.Errorf("%s: no call or literal observation inside function %q", c.ID, c.Function)
				continue
			}
			weak++
			covered++
			continue
		}
		found := false
		for _, o := range obs {
			if o.Kind != observe.KindCall || o.Line != c.Line || o.Symbol != want.Symbol {
				continue
			}
			found = true
			if c.Function != "" && o.Function != c.Function {
				t.Errorf("%s: function %q, want %q", c.ID, o.Function, c.Function)
			}
			if want.Args != nil {
				pyreaderCheckArgs(t, c.ID, o.Args, want.Args)
			}
			break
		}
		if !found {
			t.Errorf("%s: no call %q at %s:%d (calls there: %v)", c.ID, want.Symbol, c.File, c.Line, pyreaderSymbolsAt(obs, c.Line))
			continue
		}
		covered++
	}
	t.Logf("python corpus positives: %d of %d covered (%d by the weaker def-line rule)", covered, total, weak)
	if covered != total {
		t.Errorf("covered %d of %d", covered, total)
	}
}

func pyreaderSymbolsAt(obs []observe.Observation, line int) []string {
	var out []string
	for _, o := range obs {
		if o.Line == line {
			out = append(out, string(o.Kind)+":"+o.Symbol+o.Value)
		}
	}
	return out
}

// TN lines (comment, docstring, variable name, URL and prose string) produce no
// call observation and no string literal observation. A number literal or a
// constant is allowed: it is real code, not the prose.
func TestPyreaderCorpusNegatives(t *testing.T) {
	dir := pyreaderCorpusDir(t)
	truth := pyreaderLoadTruth(t, dir)
	n := 0
	for _, c := range truth {
		if c.Label != "TN" {
			continue
		}
		n++
		for _, o := range pyreaderReadFile(t, dir, c.File) {
			if o.Line != c.Line {
				continue
			}
			isNumber := o.Kind == observe.KindLiteral && o.Value == o.Raw && pyreaderIsNumber(o.Value)
			if o.Kind == observe.KindCall || (o.Kind == observe.KindLiteral && !isNumber) {
				t.Errorf("%s: %s observation on TN line %s:%d: %+v", c.ID, o.Kind, c.File, c.Line, o)
			}
		}
	}
	if n == 0 {
		t.Fatal("no TN cases found")
	}
	t.Logf("python corpus negatives: %d of %d silent", n, n)
}

func pyreaderIsNumber(s string) bool {
	_, err := strconv.ParseInt(s, 0, 64)
	return err == nil
}

// A whole-file check on the noise fixture: no string literal observation at all
// (docstring, prose and URL strings) and no call.
func TestPyreaderCorpusNoiseFile(t *testing.T) {
	dir := pyreaderCorpusDir(t)
	for _, o := range pyreaderReadFile(t, dir, "app/noise.py") {
		if o.Kind == observe.KindCall || (o.Kind == observe.KindLiteral && !pyreaderIsNumber(o.Value)) {
			t.Errorf("unexpected %s observation in noise.py: %+v", o.Kind, o)
		}
	}
}

// Wrapper facts a later stage needs for the one-hop wrapper case: the inner call
// passes a parameter name, the outer call passes a literal.
func TestPyreaderCorpusWrapperFacts(t *testing.T) {
	dir := pyreaderCorpusDir(t)
	obs := pyreaderReadFile(t, dir, "app/indirect.py")
	var inner, outer *observe.Observation
	for i, o := range obs {
		switch {
		case o.Kind == observe.KindCall && o.Symbol == "hashlib.new" && o.Function == "digest_with":
			inner = &obs[i]
		case o.Kind == observe.KindCall && o.Symbol == "digest_with":
			outer = &obs[i]
		}
	}
	if inner == nil || outer == nil {
		t.Fatalf("calls missing: %v", pyreaderSymbols(obs))
	}
	if inner.Args[0].Kind != observe.ArgIdentifier || inner.Args[0].Value != "name" || inner.Args[0].Resolved != "" {
		t.Errorf("inner arg %+v", inner.Args[0])
	}
	if outer.Args[0].Kind != observe.ArgLiteral || outer.Args[0].Value != "md5" || outer.Function != "uses_wrapper" {
		t.Errorf("outer %+v", outer)
	}
}

// Whole corpus: every file reads without error and passes observe.Validate.
func TestPyreaderCorpusAllFilesValid(t *testing.T) {
	dir := pyreaderCorpusDir(t)
	n := 0
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".py") {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		pyreaderReadFile(t, dir, filepath.ToSlash(rel))
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no .py files in the corpus")
	}
}

// ---- resolution -----------------------------------------------------------

func TestPyreaderImportsAndAliases(t *testing.T) {
	t.Parallel()
	src := `import hashlib
import Crypto.Cipher.AES as A
import os.path
from hashlib import md5 as m, sha1
from cryptography.hazmat.primitives import hashes as H
from . import local
from ..pkg.mod import thing
from star.mod import *
import json
try:
    import simplejson as json
except ImportError:
    pass

hashlib.md5(b"x")
A.new(key)
os.path.join("a")
m(1)
sha1(2)
H.SHA256()
local.f()
thing()
unknown.call()
json.dumps(1)
self.x.y(1)
"".join(a)
foo()()
a[0].b(1)
`
	obs := pyreaderRead(t, "m.py", src)
	wantImports := map[string]string{
		"hashlib": "", "Crypto.Cipher.AES": "A", "os.path": "", "hashlib.md5": "m", "hashlib.sha1": "",
		"cryptography.hazmat.primitives.hashes": "H", ".local": "", "..pkg.mod.thing": "", "star.mod.*": "",
		"json": "", "simplejson": "json",
	}
	got := map[string]string{}
	for _, o := range pyreaderKind(obs, observe.KindImport) {
		got[o.Symbol] = o.Value
	}
	for sym, alias := range wantImports {
		if v, ok := got[sym]; !ok || v != alias {
			t.Errorf("import %q alias %q (present %v), want %q", sym, v, ok, alias)
		}
	}
	if len(got) != len(wantImports) {
		t.Errorf("imports %v", got)
	}
	want := []string{
		"hashlib.md5", "Crypto.Cipher.AES.new", "os.path.join", "hashlib.md5", "hashlib.sha1",
		"cryptography.hazmat.primitives.hashes.SHA256", ".local.f", "..pkg.mod.thing", "unknown.call",
		"json.dumps", // two conflicting imports of json: kept as written
		"self.x.y", "?.join", "foo", "foo()", "a[].b",
	}
	// foo()() is two calls: foo and then the result of foo()
	syms := pyreaderSymbols(obs)
	if strings.Join(syms, ",") != strings.Join(want, ",") {
		t.Errorf("symbols:\n got %v\nwant %v", syms, want)
	}
}

func TestPyreaderShadowingAndLocalImports(t *testing.T) {
	t.Parallel()
	src := `import hashlib
from hashlib import md5

def param(md5):
    return md5(1)

def local_assign():
    md5 = Other()
    return md5("x")

def local_import():
    import hmac
    return hmac.new(1)

def after():
    return hmac.new(2)

def nested():
    def deep():
        return hashlib.sha1(1)
    return deep

class K:
    md5 = 5
    def m(self):
        return md5(3)
`
	obs := pyreaderRead(t, "m.py", src)
	byLine := map[int]string{}
	for _, o := range pyreaderCalls(obs) {
		byLine[o.Line] = o.Symbol
	}
	want := map[int]string{
		5: "md5", 8: "Other", 9: "md5", 13: "hmac.new", 16: "hmac.new", 20: "hashlib.sha1", 26: "hashlib.md5",
	}
	for line, sym := range want {
		if byLine[line] != sym {
			t.Errorf("line %d: symbol %q, want %q", line, byLine[line], sym)
		}
	}
}

func TestPyreaderModuleAlias(t *testing.T) {
	t.Parallel()
	obs := pyreaderRead(t, "m.py", "import hashlib\nnew = hashlib.new\nplain = other.thing\nnew('x')\nplain(1)\n")
	got := pyreaderSymbols(obs)
	if strings.Join(got, ",") != "hashlib.new,plain" {
		t.Errorf("got %v", got)
	}
}

// ---- arguments, constants and folding --------------------------------------

func TestPyreaderArgumentKinds(t *testing.T) {
	t.Parallel()
	obs := pyreaderRead(t, "m.py", `f("s", 'r', b"by", 1, -2, 3.5, 0x1F, True, None, x, a.b.c, g(1), [1, 2], *rest, **kw, k=1, n="v")`)
	c := pyreaderCall(t, obs, "f")
	want := []pyreaderArgWant{
		{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: "s"},
		{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: "r"},
		{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: "by"},
		{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: "1"},
		{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: "-2"},
		{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: "3.5"},
		{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: "0x1F"},
		{Kind: observe.ArgLiteral, LitType: observe.LitBool, Value: "True"},
		{Kind: observe.ArgLiteral, LitType: observe.LitNull, Value: "None"},
		{Kind: observe.ArgIdentifier, Value: "x"},
		{Kind: observe.ArgIdentifier, Value: "a.b.c"},
		{Kind: observe.ArgExpression, Value: "g(1)"},
		{Kind: observe.ArgExpression, Value: "[1, 2]"},
		{Kind: observe.ArgExpression, Value: "*rest"},
		{Kind: observe.ArgExpression, Value: "**kw"},
		{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: "1", Name: "k"},
		{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: "v", Name: "n"},
	}
	pyreaderCheckArgs(t, "kinds", c.Args, want)
}

func TestPyreaderConstantsAndFolding(t *testing.T) {
	t.Parallel()
	src := `MODE = "CBC"
BITS = 2 ** 5 + 0x10
NAME = "AES/" + MODE
FNAME = f"AES-{BITS}-{MODE}"
IMPL = ("AES" "/" 'GCM')
DYN = os.environ["X"]
TWICE = "a"
TWICE = "b"
LIST = ["a", "b"]
_PRIV = "p"
lower = "not a constant"

class C:
    PAD = "PKCS7"
    def run(self, p=PAD):
        f(self.PAD, C.PAD, PAD, MODE, BITS, NAME, FNAME, IMPL, DYN, TWICE)
        f("x" + MODE, "AES-" + dyn, f"{dyn}", f"{MODE!r}", MODE + 1, lower, 1 + 2, "a" "b", f"plain")
`
	obs := pyreaderRead(t, "app/m.py", src)
	consts := map[string]string{}
	var order []string
	for _, o := range pyreaderKind(obs, observe.KindConstant) {
		order = append(order, o.Symbol)
		consts[o.Symbol] = o.Value
	}
	wantConst := map[string]string{
		"MODE": "CBC", "BITS": "48", "NAME": "AES/CBC", "FNAME": "AES-48-CBC", "IMPL": "AES/GCM", "DYN": "",
		"LIST": "", "_PRIV": "p", "C.PAD": "PKCS7",
	}
	for k, v := range wantConst {
		if got, ok := consts[k]; !ok || got != v {
			t.Errorf("constant %s = %q (present %v), want %q", k, got, ok, v)
		}
	}
	nTwice := 0
	for _, o := range pyreaderKind(obs, observe.KindConstant) {
		if o.Symbol == "TWICE" {
			nTwice++
			if o.Value != "a" && o.Value != "b" {
				t.Errorf("TWICE value %q", o.Value)
			}
		}
	}
	if nTwice != 2 {
		t.Errorf("TWICE reported %d times, want once per assignment", nTwice)
	}
	if _, ok := consts["lower"]; ok {
		t.Errorf("lower-case name reported as a constant")
	}
	// BITS is a number: its own constant carries the folded value
	calls := pyreaderCalls(obs)
	var f1, f2 observe.Observation
	for _, c := range calls {
		if c.Symbol == "f" && c.Line == 16 {
			f1 = c
		}
		if c.Symbol == "f" && c.Line == 17 {
			f2 = c
		}
	}
	type res struct{ resolved, prov string }
	wantRes := []res{
		{"PKCS7", "const C.PAD at app/m.py:14"}, // self.PAD
		{"PKCS7", "const C.PAD at app/m.py:14"}, // C.PAD
		{"PKCS7", "const C.PAD at app/m.py:14"}, // PAD inside the method is not visible (class scope): see below
		{"CBC", "const MODE at app/m.py:1"},
		{"48", "const BITS at app/m.py:2 (number)"},
		{"AES/CBC", "const NAME at app/m.py:3; const MODE at app/m.py:1"},
		{"AES-48-CBC", "const FNAME at app/m.py:4; const BITS at app/m.py:2 (number); const MODE at app/m.py:1"},
		{"AES/GCM", "const IMPL at app/m.py:5"},
		{"", ""}, // DYN: unknown
		{"", ""}, // TWICE: assigned twice, ambiguous
	}
	for i, w := range wantRes {
		a := f1.Args[i]
		if i == 2 {
			// a bare class constant is not visible from a method body
			if a.Resolved != "" {
				t.Errorf("bare class constant resolved inside a method: %+v", a)
			}
			continue
		}
		if a.Resolved != w.resolved || a.Provenance != w.prov {
			t.Errorf("f arg %d (%s): resolved %q prov %q, want %q %q", i, a.Value, a.Resolved, a.Provenance, w.resolved, w.prov)
		}
	}
	if len(f1.Args) != 10 {
		t.Errorf("args %d", len(f1.Args))
	}
	// line 17
	if len(f2.Args) != 9 {
		t.Fatalf("line 17 args: %+v", f2.Args)
	}
	a := f2.Args
	if a[0].Kind != observe.ArgExpression || a[0].Resolved != "xCBC" || !strings.HasPrefix(a[0].Provenance, "folded at app/m.py:17 from const MODE") {
		t.Errorf("x+MODE: %+v", a[0])
	}
	if a[1].Resolved != "" || a[1].Kind != observe.ArgExpression {
		t.Errorf("AES- + dyn must stay unknown: %+v", a[1])
	}
	if a[2].Resolved != "" || a[3].Resolved != "" {
		t.Errorf("f-string with unknown hole or conversion must stay unknown: %+v %+v", a[2], a[3])
	}
	if a[4].Resolved != "" {
		t.Errorf("string + number must not fold: %+v", a[4])
	}
	if a[5].Kind != observe.ArgIdentifier || a[5].Resolved != "" {
		t.Errorf("lower-case name is not a constant: %+v", a[5])
	}
	if a[6].Resolved != "3" || a[6].Provenance != "folded literals at app/m.py:17" {
		t.Errorf("1 + 2: %+v", a[6])
	}
	if a[7].Kind != observe.ArgLiteral || a[7].Value != "ab" {
		t.Errorf("implicit concatenation is one literal: %+v", a[7])
	}
	if a[8].Kind != observe.ArgLiteral || a[8].Value != "plain" {
		t.Errorf("f-string without holes is a literal: %+v", a[8])
	}
}

func TestPyreaderLiteralObservations(t *testing.T) {
	t.Parallel()
	src := `x = "AES/CBC"
y = ["a", "b"]
z = "SHA-1 and DES are not used in this module"
w = 0xFF
f("direct")
v = "Mersenne Twister PRNG"
u = "x" + "y"
`
	obs := pyreaderRead(t, "m.py", src)
	var got []string
	for _, o := range pyreaderKind(obs, observe.KindLiteral) {
		got = append(got, strconv.Itoa(o.Line)+":"+o.Value)
	}
	want := "1:AES/CBC,2:a,2:b,4:0xFF,6:Mersenne Twister PRNG,7:xy"
	if strings.Join(got, ",") != want {
		t.Errorf("literals %v, want %s", got, want)
	}
}

// ---- comments, docstrings, strings ----------------------------------------

func TestPyreaderNeverReadsCommentsOrDocstrings(t *testing.T) {
	t.Parallel()
	src := `# hashlib.md5(x) in a comment
"""module doc: hashlib.md5(x), key = "AES" """
x = 1  # trailing hashlib.sha1(y)
def f():
    """hashlib.md5(1)
    and hashlib.sha1(2)
    """
    'single quoted docstring hashlib.new("a")'
    return 2
class C:
    '''class doc call_me(3)'''
    def m(self):
        "doc call_me(4)"
        # call_me(5)
        pass
s = "text with a # hash and call_me(6)"
t = '''multi
call_me(7)
'''
u = r"raw \" call_me(8)"
if x: pass  # call_me(9)
`
	obs := pyreaderRead(t, "doc.py", src)
	for _, o := range obs {
		if o.Kind == observe.KindCall {
			t.Errorf("call observed from a comment, docstring or string: %+v", o)
		}
		if o.Kind == observe.KindLiteral && (strings.Contains(o.Value, "call_me") || strings.Contains(o.Value, "md5")) && o.Line != 16 && o.Line != 17 && o.Line != 20 {
			t.Errorf("literal from a docstring or comment: %+v", o)
		}
	}
}

// ---- enclosing function, scopes, syntax coverage ----------------------------

func TestPyreaderEnclosingFunction(t *testing.T) {
	t.Parallel()
	src := `top()

def outer(a=dflt()):  # a default sits inside the def line: reported with the def as its function
    first()
    def inner():
        second()
    lam = lambda: third()
    third_b = [fourth(i) for i in range(5)]
    return inner

class K:
    body_call()
    attr = 1
    def method(self):
        fifth()
        class Nested:
            deep()
            def nm(self):
                sixth()

    @deco(arg=1)
    async def amethod(self):
        await seventh()

with open(p) as fh:
    eighth()
`
	obs := pyreaderRead(t, "m.py", src)
	want := map[string]string{
		"top": "", "dflt": "outer", "first": "outer", "second": "inner", "third": "outer", "fourth": "outer", "range": "outer",
		"body_call": "", "fifth": "method", "deep": "method", "sixth": "nm", "deco": "", "seventh": "amethod",
		"open": "", "eighth": "",
	}
	got := map[string]string{}
	for _, o := range pyreaderCalls(obs) {
		got[o.Symbol] = o.Function
	}
	for sym, fn := range want {
		if f, ok := got[sym]; !ok || f != fn {
			t.Errorf("call %s: function %q (present %v), want %q", sym, f, ok, fn)
		}
	}
}

func TestPyreaderFStringHolesAndLambdas(t *testing.T) {
	t.Parallel()
	src := `a = f"{one()} and {two(3)!r:>{width()}} {{not_a_call()}}"
b = f'''{
    three()
}'''
c = f"{d["k"]} {four('x')}"
e = (lambda q=five(): six(q))()
g = {k: seven(v) for k, v in items() if eight(k)}
h = x if nine() else ten()
`
	obs := pyreaderRead(t, "m.py", src)
	got := strings.Join(pyreaderSymbols(obs), ",")
	want := "one,two,width,three,four,five,six,?,items,seven,eight,nine,ten"
	// calling a lambda: the callee is not a name, so the symbol is "?"
	wantSorted := map[string]bool{}
	for _, s := range strings.Split(want, ",") {
		wantSorted[s] = true
	}
	for _, s := range strings.Split(got, ",") {
		if !wantSorted[s] {
			t.Errorf("unexpected call %q in %s", s, got)
		}
		delete(wantSorted, s)
	}
	for s := range wantSorted {
		t.Errorf("missing call %q in %s", s, got)
	}
}

func TestPyreaderPython2AndMalformedStillYieldCalls(t *testing.T) {
	t.Parallel()
	src := `import hashlib
print "digest", hashlib.md5(data).hexdigest()
exec "x = 1" in ns
def f(a, (b, c)):
    return hashlib.sha1(a)
if x ==:
    hashlib.new("ok")
broken = hashlib.md5(
def after():
    hashlib.sha256(1)
class :
    pass
x = [1, 2,
def after2():
    hashlib.sha512(1)
`
	obs := pyreaderRead(t, "m.py", src)
	have := map[string]string{}
	for _, o := range pyreaderCalls(obs) {
		have[o.Symbol] = o.Function
	}
	for sym, fn := range map[string]string{
		"hashlib.md5": "", "hashlib.sha1": "f", "hashlib.new": "", "hashlib.sha256": "after", "hashlib.sha512": "after2",
	} {
		if f, ok := have[sym]; !ok || f != fn {
			t.Errorf("%s: function %q (present %v), want %q; calls %v", sym, f, ok, fn, pyreaderSymbols(obs))
		}
	}
}

func TestPyreaderStatementForms(t *testing.T) {
	t.Parallel()
	src := `a: int = f1()
b: "T"
c, d = f2(), f3()
e += f4()
for i, (j, k) in f5(): f6()
while f7(): f8()
with (f9() as x, f10() as y):
    f11()
try:
    f12()
except (A, B) as err:
    f13()
except* C:
    f14()
else:
    f15()
finally:
    f16()
assert f17(), f18()
del d[f19()]
raise E(f20()) from f21()
x = yield f22()
y = await f23()
print(*f24(), sep=f25())
if x: f26()
elif y: f27()
else: f28()
z = a if b else f29()
w = not f30()
v = f31()[f32()]
f33(x for x in f34())
f35(a, key=lambda x: f36(x))
global_ = {**f37(), "k": f38()}
m = [*f39(), f40()]
n = a < f41() <= b
@f42
@f43.g(1)
def decorated(): f44()
s = f45(1); t = f46(2)
`
	obs := pyreaderRead(t, "m.py", src)
	have := map[string]bool{}
	for _, o := range pyreaderCalls(obs) {
		have[o.Symbol] = true
	}
	for i := 1; i <= 46; i++ {
		sym := "f" + strconv.Itoa(i)
		if i == 42 {
			continue // a bare decorator name is not a call
		}
		if i == 43 {
			sym = "f43.g"
		}
		if !have[sym] {
			t.Errorf("missing call %s; got %v", sym, pyreaderSymbols(obs))
		}
	}
	if have["f42"] {
		t.Error("bare decorator reported as a call")
	}
}

func TestPyreaderMatchStatementAndSoftKeywords(t *testing.T) {
	t.Parallel()
	src := `match = re.match(p, s)
match.group(1)
case = 3
print(match, case)
match command.split():
    case [action]:
        run(action)
    case {"k": v} if check(v):
        go(v)
type = f(type)
`
	obs := pyreaderRead(t, "m.py", src)
	got := strings.Join(pyreaderSymbols(obs), ",")
	for _, w := range []string{"re.match", "match.group", "print", "command.split", "run", "check", "go", "f"} {
		if !strings.Contains(","+got+",", ","+w+",") {
			t.Errorf("missing %s in %s", w, got)
		}
	}
}

// ---- layout, encodings, hostile input ---------------------------------------

func TestPyreaderLayoutAndEncodings(t *testing.T) {
	t.Parallel()
	body := "import hashlib\r\n\r\ndef f(x):\r\n\treturn hashlib.md5(x)\r\n"
	cases := map[string]string{
		"crlf":     body,
		"bom":      "\xef\xbb\xbf" + body,
		"lone cr":  strings.ReplaceAll(body, "\r\n", "\r"),
		"lf":       strings.ReplaceAll(body, "\r\n", "\n"),
		"no eol":   strings.TrimRight(strings.ReplaceAll(body, "\r\n", "\n"), "\n"),
		"formfeed": strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n\n", "\n\f\n"),
	}
	for name, src := range cases {
		obs := pyreaderRead(t, "m.py", src)
		c := pyreaderCall(t, obs, "hashlib.md5")
		if c.Function != "f" || c.Line != 4 || c.Col != 9 {
			t.Errorf("%s: call at %d:%d in %q", name, c.Line, c.Col, c.Function)
		}
	}
	// the BOM is not part of column 1
	obs := pyreaderRead(t, "m.py", "\xef\xbb\xbfimport os\n")
	if o := pyreaderKind(obs, observe.KindImport); len(o) != 1 || o[0].Col != 8 || o[0].Line != 1 {
		t.Errorf("bom import %+v", o)
	}
}

func TestPyreaderEscapes(t *testing.T) {
	t.Parallel()
	obs := pyreaderRead(t, "m.py", `f("a\tb\x41\u00e9\101\\", r"raw\n", "line\
cont", b"\xff", "bad\xZZ", "\N{BULLET}")`)
	c := pyreaderCall(t, obs, "f")
	want := []string{"a\tbA\u00e9A\\", `raw\n`, "linecont", "\u00ff", `bad\xZZ`, `\N{BULLET}`}
	for i, w := range want {
		if c.Args[i].Value != w {
			t.Errorf("arg %d: %q, want %q", i, c.Args[i].Value, w)
		}
	}
}

func TestPyreaderHostileInputs(t *testing.T) {
	t.Parallel()
	deepParens := strings.Repeat("(", 5000) + "1" + strings.Repeat(")", 5000)
	cases := map[string]string{
		"empty":            "",
		"only bom":         "\xef\xbb\xbf",
		"only newlines":    "\n\n\r\n\r",
		"invalid utf8":     "x = f(\"\xff\xfe\")\n# \xc3\x28\nname\xff = g(1)\n",
		"nul bytes":        "x = 1\x00\x00 f(2)\n\x00",
		"binary":           string([]byte{0x7f, 'E', 'L', 'F', 0, 1, 2, 3, 0xff, 0xfe, '(', ')', '\'', '"'}),
		"unterminated str": "x = 'abc\ny = f(1)\n",
		"unterminated tri": "x = '''abc\ny = f(1)\n",
		"unterminated f":   "x = f\"{a\ny = f(1)\n",
		"open bracket":     "x = (1,\ny = f(1)\n",
		"open bracket def": "x = (1,\ndef g():\n    f(2)\n",
		"close bracket":    ")))\n]]]\n}}}\nf(1)\n",
		"deep parens":      deepParens,
		"deep call chain":  strings.Repeat("f(", 3000) + strings.Repeat(")", 3000),
		"deep lists":       "x = " + strings.Repeat("[", 4000) + strings.Repeat("]", 4000),
		"deep indent":      deepIndent(300),
		"long chain":       "x = 1" + strings.Repeat(" + 1", 30000),
		"long attr chain":  "x = a" + strings.Repeat(".b", 30000) + "(1)",
		"huge table":       "T = [" + strings.Repeat("0x1234, ", 50000) + "]",
		"junk tokens":      "$ ? ` ! @ @@ ~ -> :: ;; ... ..... \\ \\\n",
		"backslash eof":    "x = 1 \\",
		"lambda only":      "lambda",
		"decorator only":   "@",
		"def eof":          "def f(",
		"class eof":        "class A(B,",
		"import eof":       "from . import (a,",
		"fstring nested":   "x = f\"{f\"{f\"{a}\"}\"}\"\n",
		"fstring spec":     "x = f\"{a:{b:{c:{d}}}}\"\ny = f\"{a!}\" f\"{\" f\"{}\" f\"{=}\"\n",
		"numbers":          "1e+ 0x 1__0 1.e 1..real 0b2 0o9 1_000j .5e-3\n",
		"tab indent":       "if x:\n\tf(1)\n        g(2)\n  h(3)\n",
		"stray indent":     "  f(1)\nf(2)\n    g(3)\n",
	}
	for name, src := range cases {
		obs := pyreaderRead(t, "m.py", src)
		for _, o := range obs {
			if err := o.Validate(); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	// recovery: later statements survive earlier damage
	obs := pyreaderRead(t, "m.py", "x = 'abc\ny = f(1)\n")
	if !pyreaderHas(obs, observe.KindCall, "f", "") {
		t.Errorf("no recovery after an unterminated string: %v", pyreaderSymbols(obs))
	}
	obs = pyreaderRead(t, "m.py", "x = (1,\ndef g():\n    f(2)\n")
	if o := pyreaderCall(t, obs, "f"); o.Function != "g" {
		t.Errorf("no resync at def after an open bracket: %+v", o)
	}
}

func deepIndent(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(strings.Repeat(" ", i))
		b.WriteString("if x:\n")
	}
	b.WriteString(strings.Repeat(" ", n))
	b.WriteString("f(1)\n")
	return b.String()
}

func TestPyreaderOrderAndDeterminism(t *testing.T) {
	t.Parallel()
	src := "import a\nx = f(g(1), h(2))\nK = 'v'\n"
	first := pyreaderRead(t, "z/m.py", src)
	for i := 0; i < 5; i++ {
		again := pyreaderRead(t, "z/m.py", src)
		if len(again) != len(first) {
			t.Fatal("length differs")
		}
		for j := range first {
			if first[j].Raw != again[j].Raw || first[j].Symbol != again[j].Symbol || first[j].Line != again[j].Line || first[j].Col != again[j].Col {
				t.Fatalf("run %d differs at %d", i, j)
			}
		}
	}
	for _, o := range first {
		if o.File != "z/m.py" || o.Lang != "python" {
			t.Errorf("labels %+v", o)
		}
	}
}

func TestPyreaderHonoursCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := python.New().Read(ctx, observe.File{Path: "m.py", Lang: "python", Content: []byte("f(1)\n")})
	if err == nil {
		t.Fatal("cancelled context returned no error")
	}
	// cancellation during a long parse
	big := strings.Repeat("x = f(1)\n", 400000)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	start := time.Now()
	_, err = python.New().Read(ctx2, observe.File{Path: "m.py", Lang: "python", Content: []byte(big)})
	if err == nil && time.Since(start) > 2*time.Second {
		t.Errorf("long parse ignored cancellation (%v)", time.Since(start))
	}
}

// The reader holds syntax knowledge only. This is the same tripwire the model
// package uses, applied to the reader's own sources.
func TestPyreaderHoldsNoAlgorithmKnowledge(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join("..", "..", "internal", "core", "readers", "python", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no reader sources found (%v)", err)
	}
	for _, name := range files {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range observeScanForAlgorithmWords(filepath.Base(name), src) {
			t.Errorf("algorithm knowledge in the python reader: %s", f)
		}
	}
}

func TestPyreaderLargeRealisticFilePerformance(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString("import hashlib\nfrom os import path\n")
	for i := 0; i < 5000; i++ {
		b.WriteString("def func" + strconv.Itoa(i) + "(a, b=1, *c, **d):\n    '''doc'''\n    x = hashlib.md5(a + b'k').hexdigest()  # c\n    return path.join(x, \"s\" + str(b), key=[1, 2, 3])\n\n")
	}
	start := time.Now()
	obs := pyreaderRead(t, "big.py", b.String())
	if len(pyreaderCalls(obs)) < 20000 {
		t.Errorf("calls %d", len(pyreaderCalls(obs)))
	}
	if d := time.Since(start); d > perfLimit(5*time.Second) {
		t.Errorf("%d bytes took %v", b.Len(), d)
	}
}
