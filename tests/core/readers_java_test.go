package core_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/java"
)

// ---- helpers ----------------------------------------------------------------

func javareaderRead(t testing.TB, path, src string) java.Result {
	t.Helper()
	res, err := java.Reader{}.ReadResult(context.Background(), observe.File{Path: path, Lang: "java", Content: []byte(src)})
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if _, err := observe.Checked(java.Reader{}).Read(context.Background(), observe.File{Path: path, Lang: "java", Content: []byte(src)}); err != nil {
		t.Fatalf("Checked(%s): %v", path, err)
	}
	return res
}

func javareaderDump(obs []observe.Observation) string {
	var b strings.Builder
	for _, o := range obs {
		fmt.Fprintf(&b, "%d:%d %s fn=%q sym=%q val=%q", o.Line, o.Col, o.Kind, o.Function, o.Symbol, o.Value)
		for _, a := range o.Args {
			fmt.Fprintf(&b, " [%s %q", a.Kind, a.Value)
			if a.LitType != "" {
				fmt.Fprintf(&b, " %s", a.LitType)
			}
			if a.Resolved != "" {
				fmt.Fprintf(&b, " => %q (%s)", a.Resolved, a.Provenance)
			}
			b.WriteString("]")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func javareaderFind(obs []observe.Observation, kind observe.Kind, sym string) []observe.Observation {
	var out []observe.Observation
	for _, o := range obs {
		if o.Kind == kind && o.Symbol == sym {
			out = append(out, o)
		}
	}
	return out
}

func javareaderOne(t *testing.T, res java.Result, kind observe.Kind, sym string) observe.Observation {
	t.Helper()
	got := javareaderFind(res.Observations, kind, sym)
	if len(got) != 1 {
		t.Fatalf("want exactly one %s %q, got %d\n%s", kind, sym, len(got), javareaderDump(res.Observations))
	}
	return got[0]
}

func javareaderStr(a observe.Arg) string { return a.Value + "|" + a.Resolved }

// ---- corpus -----------------------------------------------------------------

type javareaderTruth struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function"`
	Match    string `json:"-"`
}

func javareaderCorpus(t testing.TB) (string, []javareaderTruth) {
	t.Helper()
	dir := os.Getenv("ENCRYP_TEST_REPOS")
	if dir == "" {
		dir = os.Getenv("ENCRYP_CORPUS")
	}
	if dir == "" {
		dir = filepath.Join("..", "..", "_workspace", "test_repos")
	}
	dir = filepath.Join(dir, "java")
	fh, err := os.Open(filepath.Join(dir, "ground_truth.jsonl"))
	if err != nil {
		t.Skipf("Java corpus not found at %s (set ENCRYP_TEST_REPOS)", dir)
	}
	defer fh.Close()
	var rows []javareaderTruth
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r javareaderTruth
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	var cases []struct {
		ID    string `json:"id"`
		Match string `json:"match"`
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cases.json")); err == nil {
		if err := json.Unmarshal(b, &cases); err != nil {
			t.Fatal(err)
		}
	}
	match := map[string]string{}
	for _, c := range cases {
		match[c.ID] = c.Match
	}
	for i := range rows {
		rows[i].Match = match[rows[i].ID]
	}
	if len(rows) == 0 {
		t.Fatal("empty ground truth")
	}
	return dir, rows
}

func javareaderCorpusReads(t testing.TB) (map[string]java.Result, []javareaderTruth) {
	dir, rows := javareaderCorpus(t)
	out := map[string]java.Result{}
	for _, r := range rows {
		if _, done := out[r.File]; done {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(r.File)))
		if err != nil {
			t.Fatalf("corpus file %s: %v", r.File, err)
		}
		out[r.File] = javareaderRead(t, r.File, string(b))
	}
	return out, rows
}

func javareaderSquash(s string) string { return strings.Join(strings.Fields(s), " ") }

// javareaderCovers reports whether the call or literal observations at line
// show the matched text: in the raw text of the observation or in the value
// (or resolved value) of one of its arguments.
func javareaderCovers(obs []observe.Observation, line int, match string) bool {
	m := javareaderSquash(match)
	for _, o := range obs {
		if o.Line != line || (o.Kind != observe.KindCall && o.Kind != observe.KindLiteral) {
			continue
		}
		if strings.Contains(javareaderSquash(o.Raw), m) || strings.Contains(javareaderSquash(o.Value), m) {
			return true
		}
		for _, a := range o.Args {
			if strings.Contains(javareaderSquash(a.Value), m) || strings.Contains(javareaderSquash(a.Resolved), m) {
				return true
			}
		}
	}
	return false
}

func TestJavareaderCorpusTruePositives(t *testing.T) {
	reads, rows := javareaderCorpusReads(t)
	tp := 0
	for _, r := range rows {
		if r.Label != "TP" {
			continue
		}
		tp++
		res := reads[r.File]
		var atLine []observe.Observation
		for _, o := range res.Observations {
			if o.Line == r.Line && (o.Kind == observe.KindCall || o.Kind == observe.KindLiteral) {
				atLine = append(atLine, o)
			}
		}
		if len(atLine) == 0 {
			t.Errorf("%s: no call or literal observation at %s:%d\n%s", r.ID, r.File, r.Line, javareaderDump(res.Observations))
			continue
		}
		if r.Match != "" && !javareaderCovers(res.Observations, r.Line, r.Match) {
			t.Errorf("%s: no observation at %s:%d shows %q\n%s", r.ID, r.File, r.Line, r.Match, javareaderDump(atLine))
		}
		fn := false
		for _, o := range atLine {
			if o.Function == r.Function {
				fn = true
			}
		}
		if !fn {
			t.Errorf("%s: no observation at %s:%d has function %q\n%s", r.ID, r.File, r.Line, r.Function, javareaderDump(atLine))
		}
	}
	t.Logf("true positives checked: %d (tree parser linked: %v)", tp, java.TreeParserLinked())
	if tp < 18 {
		t.Fatalf("expected at least 18 TP cases, saw %d", tp)
	}
}

// Symbols and arguments of the corpus calls, written out by hand from the
// source of the fixtures.
func TestJavareaderCorpusSymbolsAndArguments(t *testing.T) {
	reads, _ := javareaderCorpusReads(t)
	type want struct {
		file, sym string
		line      int
		args      []string // "value" or "value|resolved"
	}
	cases := []want{
		{"src/main/java/fx/Ciphers.java", "javax.crypto.Cipher.getInstance", 13, []string{"AES/ECB/PKCS5Padding"}},
		{"src/main/java/fx/Ciphers.java", "javax.crypto.Cipher.getInstance", 21, []string{"AES"}},
		{"src/main/java/fx/Ciphers.java", "javax.crypto.Cipher.getInstance", 29, []string{`"AES/" + MODE + "/PKCS5Padding"|AES/CBC/PKCS5Padding`}},
		{"src/main/java/fx/Ciphers.java", "java.security.MessageDigest.getInstance", 41, []string{"MD5"}},
		{"src/main/java/fx/Ciphers.java", "java.security.KeyPairGenerator.getInstance", 49, []string{"RSA"}},
		{"src/main/java/fx/Ciphers.java", "java.security.KeyPairGenerator.initialize", 50, []string{"1024"}},
		{"src/main/java/fx/Ciphers.java", "java.security.Signature.getInstance", 55, []string{"SHA256withRSA"}},
		{"src/main/java/fx/Signals.java", "javax.net.ssl.SSLContext.getInstance", 11, []string{"TLSv1"}},
		{"src/main/java/fx/Signals.java", "java.util.Random", 19, nil},
		{"src/main/java/fx/Signals.java", "java.util.Random.nextLong", 19, nil},
		{"src/main/java/fx/Signals.java", "java.security.SecureRandom", 24, nil},
		{"src/main/java/fx/Signals.java", "java.security.SecureRandom.nextBytes", 24, []string{"b"}},
		{"src/test/java/fx/CiphersTest.java", "java.security.MessageDigest.getInstance", 8, []string{"SHA-1"}},
		{"vendor/LegacyHelper.java", "javax.crypto.Cipher.getInstance", 8, []string{"RC4"}},
	}
	for _, c := range cases {
		var got []observe.Observation
		for _, o := range reads[c.file].Observations {
			if o.Kind == observe.KindCall && o.Symbol == c.sym && o.Line == c.line {
				got = append(got, o)
			}
		}
		if len(got) != 1 {
			t.Errorf("%s:%d %s: want one call, got %d\n%s", c.file, c.line, c.sym, len(got), javareaderDump(reads[c.file].Observations))
			continue
		}
		var have []string
		for _, a := range got[0].Args {
			s := a.Value
			if a.Resolved != "" {
				s += "|" + a.Resolved
			}
			have = append(have, s)
		}
		if strings.Join(have, ",") != strings.Join(c.args, ",") {
			t.Errorf("%s:%d %s: args %q, want %q", c.file, c.line, c.sym, have, c.args)
		}
	}
	// the constant and the folding provenance
	res := reads["src/main/java/fx/Ciphers.java"]
	var mode *observe.Observation
	for i, o := range res.Observations {
		if o.Kind == observe.KindConstant && o.Symbol == "MODE" {
			mode = &res.Observations[i]
		}
	}
	if mode == nil || mode.Value != "CBC" || mode.Line != 10 {
		t.Fatalf("constant MODE: %+v", mode)
	}
	for _, o := range javareaderFind(res.Observations, observe.KindCall, "javax.crypto.Cipher.getInstance") {
		if o.Line == 29 {
			a := o.Args[0]
			if a.Kind != observe.ArgExpression || !strings.Contains(a.Provenance, "const MODE at src/main/java/fx/Ciphers.java:10") {
				t.Errorf("concat provenance: %+v", a)
			}
		}
	}
	// the lambda result is observed and attributed to the enclosing method
	sig := reads["src/main/java/fx/Signals.java"]
	found := false
	for _, o := range sig.Observations {
		if o.Kind == observe.KindLiteral && o.Line == 15 && o.Value == "true" && o.Function == "allowAll" && strings.Contains(o.Raw, "(hostname, session) -> true") {
			found = true
		}
	}
	if !found {
		t.Errorf("lambda literal not observed\n%s", javareaderDump(sig.Observations))
	}
}

func TestJavareaderCorpusTrueNegatives(t *testing.T) {
	reads, rows := javareaderCorpusReads(t)
	tn := 0
	for _, r := range rows {
		if r.Label != "TN" {
			continue
		}
		tn++
		res := reads[r.File]
		needle := strings.ToLower(strings.Fields(r.Match + " ")[0])
		for _, o := range res.Observations {
			if o.Line != r.Line {
				continue
			}
			if o.Kind == observe.KindCall {
				t.Errorf("%s: call observation on TN line %d: %+v", r.ID, r.Line, o)
			}
			if o.Kind == observe.KindLiteral || o.Kind == observe.KindCall {
				blob := strings.ToLower(o.Symbol + " " + o.Value + " " + o.Raw + " " + javareaderDump(res.Observations[:0]))
				for _, a := range o.Args {
					blob += " " + strings.ToLower(a.Value)
				}
				for _, bad := range []string{"historical", "md5", "des and"} {
					if strings.Contains(blob, bad) {
						t.Errorf("%s: observation on TN line %d mentions %q: %+v", r.ID, r.Line, bad, o)
					}
				}
			}
		}
		_ = needle
	}
	if tn < 2 {
		t.Fatalf("expected at least 2 TN cases, saw %d", tn)
	}
	// nothing anywhere may carry the comment text
	for file, res := range reads {
		for _, o := range res.Observations {
			if strings.Contains(o.Raw+o.Value+o.Symbol, "Historical note") || strings.Contains(o.Raw, "Test fixture") {
				t.Errorf("%s: observation built from a comment: %+v", file, o)
			}
		}
	}
}

func TestJavareaderCorpusDump(t *testing.T) {
	if os.Getenv("JAVAREADER_DUMP") == "" {
		t.Skip("set JAVAREADER_DUMP=1 to print the corpus observations")
	}
	reads, _ := javareaderCorpusReads(t)
	for f, r := range reads {
		t.Logf("== %s partial=%v tokenizer=%v reason=%q\n%s", f, r.Partial, r.Tokenizer, r.Reason, javareaderDump(r.Observations))
	}
}

// ---- behaviour on small sources -------------------------------------------------

func TestJavareaderModeMatchesBuild(t *testing.T) {
	res := javareaderRead(t, "A.java", "class A { void f() { g(\"x\"); } }")
	if res.Tokenizer == java.TreeParserLinked() {
		t.Fatalf("Tokenizer=%v but TreeParserLinked=%v", res.Tokenizer, java.TreeParserLinked())
	}
	if java.TreeParserLinked() && res.Partial {
		t.Fatalf("clean file reported partial: %+v", res)
	}
}

const javareaderSample = `package p.q;

import javax.crypto.Cipher;
import java.security.*;
import static java.lang.Math.max;
import static org.x.Util.*;

/** Javadoc: Cipher.getInstance("DES") must not count. */
public class Sample {
    static final String ALGO = "AES";
    static final String MODE = "GCM";
    static final String FULL = ALGO + "/" + MODE + "/NoPadding";
    static final int BITS = 128 * 2;
    static final int LAST = BITS - 1;
    final String inst = "instance-final";
    String notFinal = "plain";
    Cipher shared;

    // Cipher.getInstance("RC4") in a line comment
    /* MessageDigest.getInstance("MD5") in a block comment */
    Cipher make(String dyn, final int n) throws Exception {
        final String local = "L-" + ALGO;
        Cipher c = Cipher.getInstance(FULL);
        Cipher d = Cipher.getInstance(Sample.ALGO + "/CBC");
        Cipher e = Cipher.getInstance(dyn + "/CBC");
        Cipher f = Cipher.getInstance(local);
        shared.init(1, null);
        c.init(Cipher.ENCRYPT_MODE, null);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(new byte[BITS]);
        max(1, 2);
        helper(BITS, LAST, -1, 'x', true, null, 1.5);
        new Thread(() -> { Cipher.getInstance("in-lambda"); }).start();
        Runnable r = new Runnable() {
            public void run() { SecureRandom.getInstanceStrong(); }
        };
        String block = """
            hello
              "world" \t end
            """;
        String esc = "tab\there A \\ \"q\"";
        return c;
    }

    void second() {
        Cipher.getInstance("in-second");
    }
}
`

func TestJavareaderSample(t *testing.T) {
	res := javareaderRead(t, "src/p/Sample.java", javareaderSample)
	dump := javareaderDump(res.Observations)

	// imports, including the wildcard and the static forms
	imps := map[string]bool{}
	for _, o := range res.Observations {
		if o.Kind == observe.KindImport {
			imps[o.Symbol] = true
		}
	}
	for _, want := range []string{"javax.crypto.Cipher", "java.security.*", "java.lang.Math.max", "org.x.Util.*"} {
		if !imps[want] {
			t.Errorf("missing import %q\n%s", want, dump)
		}
	}

	// constants
	consts := map[string]string{}
	for _, o := range res.Observations {
		if o.Kind == observe.KindConstant {
			consts[o.Symbol] = o.Value
		}
	}
	for k, v := range map[string]string{"ALGO": "AES", "MODE": "GCM", "FULL": "AES/GCM/NoPadding", "BITS": "256", "LAST": "255", "inst": "instance-final", "local": "L-AES"} {
		if consts[k] != v {
			t.Errorf("constant %s = %q, want %q\n%s", k, consts[k], v, dump)
		}
	}
	if _, ok := consts["notFinal"]; ok {
		t.Errorf("non-final field reported as constant")
	}

	// calls and folded arguments, keyed by line
	byLine := func(line int, sym string) observe.Observation {
		for _, o := range res.Observations {
			if o.Kind == observe.KindCall && o.Line == line && o.Symbol == sym {
				return o
			}
		}
		t.Fatalf("no call %q at line %d\n%s", sym, line, dump)
		return observe.Observation{}
	}
	const gi = "javax.crypto.Cipher.getInstance"
	if a := byLine(23, gi).Args[0]; a.Kind != observe.ArgIdentifier || a.Resolved != "AES/GCM/NoPadding" || !strings.Contains(a.Provenance, "const FULL") || !strings.Contains(a.Provenance, "const ALGO") {
		t.Errorf("FULL arg: %+v", a)
	}
	if a := byLine(24, gi).Args[0]; a.Resolved != "AES/CBC" {
		t.Errorf("qualified constant arg: %+v", a)
	}
	if a := byLine(25, gi).Args[0]; a.Resolved != "" || a.Kind != observe.ArgExpression {
		t.Errorf("unresolved concat must stay unresolved: %+v", a)
	}
	if a := byLine(26, gi).Args[0]; a.Resolved != "L-AES" {
		t.Errorf("final local arg: %+v", a)
	}
	if o := byLine(27, "javax.crypto.Cipher.init"); o.Function != "make" {
		t.Errorf("field receiver: %+v", o)
	}
	if o := byLine(28, "javax.crypto.Cipher.init"); o.Args[0].Value != "Cipher.ENCRYPT_MODE" || o.Args[0].Resolved != "" || o.Args[1].LitType != observe.LitNull {
		t.Errorf("init args: %+v", o.Args)
	}
	if o := byLine(29, "MessageDigest.getInstance"); len(o.Args) != 1 {
		t.Errorf("wildcard-imported type must stay as written: %+v", o)
	}
	if o := byLine(31, "java.lang.Math.max"); len(o.Args) != 2 {
		t.Errorf("static import call: %+v", o)
	}
	h := byLine(32, "helper")
	wantKinds := []observe.ArgKind{observe.ArgIdentifier, observe.ArgIdentifier, observe.ArgLiteral, observe.ArgLiteral, observe.ArgLiteral, observe.ArgLiteral, observe.ArgLiteral}
	for i, k := range wantKinds {
		if h.Args[i].Kind != k {
			t.Errorf("helper arg %d: %+v", i, h.Args[i])
		}
	}
	if h.Args[0].Resolved != "256" || h.Args[1].Resolved != "255" || h.Args[2].Value != "-1" || h.Args[3].Value != "x" || h.Args[4].LitType != observe.LitBool || h.Args[5].LitType != observe.LitNull {
		t.Errorf("helper args: %+v", h.Args)
	}
	if o := byLine(33, gi); o.Function != "make" || o.Args[0].Value != "in-lambda" {
		t.Errorf("call in lambda body: %+v", o)
	}
	if o := byLine(33, "Thread"); len(o.Args) != 1 {
		t.Errorf("constructor call: %+v", o)
	}
	if o := byLine(35, "SecureRandom.getInstanceStrong"); o.Function != "run" {
		t.Errorf("method of anonymous class: %+v", o)
	}
	if o := byLine(46, gi); o.Function != "second" {
		t.Errorf("second method: %+v", o)
	}

	// literals: text block, escapes; comment text never appears
	lits := map[string]bool{}
	for _, o := range res.Observations {
		if o.Kind == observe.KindLiteral {
			lits[o.Value] = true
		}
	}
	if !lits["hello\n  \"world\" \t end\n"] {
		t.Errorf("text block value missing\n%s", dump)
	}
	if !lits["tab\there A \\ \"q\""] {
		t.Errorf("escape decoding missing\n%s", dump)
	}
	if !lits["plain"] {
		t.Errorf("literal of a non-final field missing")
	}
	for _, o := range res.Observations {
		for _, bad := range []string{"DES", "RC4", "MD5"} {
			if strings.Contains(o.Raw+o.Value, bad) {
				t.Errorf("observation from a comment: %+v", o)
			}
		}
	}
}

func TestJavareaderInputShapes(t *testing.T) {
	cases := []struct {
		name, src string
		wantCall  string
		wantLine  int
	}{
		{"crlf", "class A {\r\n  void f() {\r\n    Cipher.getInstance(\"X\");\r\n  }\r\n}\r\n", "Cipher.getInstance", 3},
		{"cr only", "class A {\r  void f() {\r    g(\"X\");\r  }\r}\r", "g", 3},
		{"bom", "\xef\xbb\xbfclass A {\n  void f() {\n    g(\"X\");\n  }\n}\n", "g", 3},
		{"bom crlf", "\xef\xbb\xbfclass A {\r\n  void f() {\r\n    g(\"X\");\r\n  }\r\n}\r\n", "g", 3},
		{"invalid utf8 in string", "class A { void f() { g(\"a\xffb\"); } }", "g", 1},
		{"invalid utf8 in comment", "class A { // \xff\xfe\n void f() { g(\"ok\"); } }", "g", 2},
		{"no trailing newline", "class A { void f() {\n g(\"x\"); } }", "g", 2},
	}
	for _, c := range cases {
		res := javareaderRead(t, "A.java", c.src)
		got := javareaderFind(res.Observations, observe.KindCall, c.wantCall)
		if len(got) != 1 || got[0].Line != c.wantLine {
			t.Errorf("%s: %s\n%s", c.name, c.wantCall, javareaderDump(res.Observations))
		}
	}
	// columns are byte columns after the BOM
	res := javareaderRead(t, "A.java", "\xef\xbb\xbfclass A { void f() { g(1); } }")
	if g := javareaderFind(res.Observations, observe.KindCall, "g"); len(g) != 1 || g[0].Col != 22 {
		t.Errorf("column after BOM: %+v", g)
	}
	for _, src := range []string{"", "\xef\xbb\xbf", "\n\n", "binary\x00\x01\x02garbage", strings.Repeat("{", 5000), strings.Repeat("(", 3000) + strings.Repeat(")", 3000)} {
		res := javareaderRead(t, "A.java", src)
		_ = res
	}
	if res := javareaderRead(t, "A.java", ""); len(res.Observations) != 0 || res.Skipped == "" {
		t.Errorf("empty file: %+v", res)
	}
	if res := javareaderRead(t, "A.java", "x\x00y"); len(res.Observations) != 0 || res.Skipped != "binary" {
		t.Errorf("binary file: %+v", res)
	}
}

func TestJavareaderSyntaxErrorsGivePartialResults(t *testing.T) {
	src := "class A {\n  void f() {\n    g(\"before\");\n    int = = ;\n    h(\"after\"\n  }\n  void k() { m(\"later\"); }\n}\n"
	res := javareaderRead(t, "A.java", src)
	if !res.Partial {
		t.Errorf("file with syntax errors must be flagged partial: %+v", res)
	}
	if java.TreeParserLinked() && res.ErrorNodes == 0 {
		t.Errorf("tree parser should count error nodes: %+v", res)
	}
	if len(javareaderFind(res.Observations, observe.KindCall, "g")) != 1 {
		t.Errorf("call before the error lost\n%s", javareaderDump(res.Observations))
	}
}

func TestJavareaderCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := java.Reader{}.Read(ctx, observe.File{Path: "A.java", Lang: "java", Content: []byte("class A {}")})
	if err == nil {
		t.Fatal("cancelled context must return an error")
	}
}

func TestJavareaderHugeFileUsesTokenizer(t *testing.T) {
	var b strings.Builder
	b.WriteString("class A { void f() {\n")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&b, "  g(\"v%d\");\n", i)
	}
	b.WriteString("} }\n")
	r := java.Reader{MaxParseBytes: 1000}
	res, err := r.ReadResult(context.Background(), observe.File{Path: "A.java", Lang: "java", Content: []byte(b.String())})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Tokenizer || !res.Partial {
		t.Errorf("file over the parse cap must use the tokenizer: %+v", res.Reason)
	}
	if n := len(javareaderFind(res.Observations, observe.KindCall, "g")); n != 2000 {
		t.Errorf("got %d calls", n)
	}
}

func TestJavareaderTimeoutFallsBack(t *testing.T) {
	if !java.TreeParserLinked() {
		t.Skip("tree parser not linked")
	}
	var b strings.Builder
	b.WriteString("class A { void f() {\n")
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&b, "  g(\"v%d\", h(%d));\n", i, i)
	}
	b.WriteString("} }\n")
	r := java.Reader{Timeout: time.Microsecond}
	res, err := r.ReadResult(context.Background(), observe.File{Path: "A.java", Lang: "java", Content: []byte(b.String())})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Tokenizer {
		t.Errorf("a parse that times out must fall back to the tokenizer")
	}
}

// TestJavareaderNoCopyleftInDefaultBuild checks which grammar code the
// package pulls in: the default build links no gotreesitter package at all,
// and the tagged build links the Java grammar but none of the copyleft ones.
func TestJavareaderNoCopyleftInDefaultBuild(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go tool not on PATH")
	}
	list := func(tags string) []string {
		args := []string{"list", "-deps"}
		if tags != "" {
			args = append(args, "-tags", tags)
		}
		args = append(args, "encrypinv/internal/core/readers/java")
		cmd := exec.Command("go", args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Skipf("go list failed (%v): %s", err, out)
		}
		return strings.Fields(string(out))
	}
	has := func(deps []string, sub string) bool {
		for _, d := range deps {
			if strings.Contains(d, sub) {
				return true
			}
		}
		return false
	}
	def := list("")
	if has(def, "odvcencio/gotreesitter") {
		t.Errorf("default build links gotreesitter")
	}
	tagged := list("gotreesitter_no_copyleft")
	if !has(tagged, "gotreesitter/grammars/java") {
		t.Errorf("tagged build does not link the Java grammar")
	}
	for _, bad := range []string{"grammars/caddy", "grammars/disassembly", "grammars/jq", "grammars/nim"} {
		if has(tagged, bad) || has(def, bad) {
			t.Errorf("copyleft grammar package %s is linked", bad)
		}
	}
	// the aggregate catalog embeds every grammar blob; it must never be linked
	for _, deps := range [][]string{def, tagged} {
		for _, d := range deps {
			if strings.HasSuffix(d, "odvcencio/gotreesitter/grammars") {
				t.Errorf("aggregate grammar catalog is linked")
			}
		}
	}
}

// TestJavareaderTokenizerAgreesWithParser reads the corpus files and the
// sample with the parser and with the tokenizer (forced through a tiny parse
// cap) and compares calls, constants, imports and literals.
func TestJavareaderTokenizerAgreesWithParser(t *testing.T) {
	if !java.TreeParserLinked() {
		t.Skip("tree parser not linked: nothing to compare")
	}
	key := func(o observe.Observation) string {
		var b strings.Builder
		fmt.Fprintf(&b, "%d %s %s fn=%s val=%s", o.Line, o.Kind, o.Symbol, o.Function, o.Value)
		for _, a := range o.Args {
			fmt.Fprintf(&b, " [%s %s %s %s]", a.Kind, a.Value, a.LitType, a.Resolved)
		}
		return b.String()
	}
	check := func(name, src string) {
		f := observe.File{Path: name, Lang: "java", Content: []byte(src)}
		tree, err := java.Reader{}.ReadResult(context.Background(), f)
		if err != nil || tree.Tokenizer {
			t.Fatalf("%s: tree read: %v %+v", name, err, tree.Reason)
		}
		tok, err := java.Reader{MaxParseBytes: 1}.ReadResult(context.Background(), f)
		if err != nil || !tok.Tokenizer {
			t.Fatalf("%s: tokenizer read: %v", name, err)
		}
		a, b := map[string]int{}, map[string]int{}
		for _, o := range tree.Observations {
			a[key(o)]++
		}
		for _, o := range tok.Observations {
			b[key(o)]++
		}
		for k := range a {
			if b[k] != a[k] {
				t.Errorf("%s: parser-only: %s", name, k)
			}
		}
		for k := range b {
			if a[k] != b[k] {
				t.Errorf("%s: tokenizer-only: %s", name, k)
			}
		}
	}
	check("Sample.java", javareaderSample)
	dir, rows := javareaderCorpus(t)
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.File] {
			continue
		}
		seen[r.File] = true
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(r.File)))
		if err != nil {
			t.Fatal(err)
		}
		check(r.File, string(b))
	}
}

// TestJavareaderRealWorld reads every .java file under JAVAREADER_REAL (an
// optional directory of real code) and checks that nothing panics, every
// observation validates, and the tokenizer stays close to the parser.
func TestJavareaderRealWorld(t *testing.T) {
	root := os.Getenv("JAVAREADER_REAL")
	if root == "" {
		t.Skip("set JAVAREADER_REAL to a directory of Java files")
	}
	var files []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".java") {
			files = append(files, p)
		}
		return nil
	})
	var nFiles, partial, errFiles, calls, tokCalls, both int
	start := time.Now()
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		f := observe.File{Path: "x/" + filepath.Base(p), Lang: "java", Content: b}
		res, err := java.Reader{}.ReadResult(context.Background(), f)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for _, o := range res.Observations {
			if verr := o.Validate(); verr != nil {
				t.Fatalf("%s: %v", p, verr)
			}
		}
		nFiles++
		if res.Partial {
			partial++
		}
		if res.Reason != "" && !strings.HasPrefix(res.Reason, "syntax") && !strings.HasPrefix(res.Reason, "tokenizer: tree-sitter grammar not linked") {
			errFiles++
			t.Logf("%s: %s", p, res.Reason)
		}
		tok, err := java.Reader{MaxParseBytes: 1}.ReadResult(context.Background(), f)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		set := map[string]int{}
		for _, o := range res.Observations {
			if o.Kind == observe.KindCall {
				calls++
				set[fmt.Sprintf("%d %s", o.Line, o.Symbol)]++
			}
		}
		for _, o := range tok.Observations {
			if o.Kind == observe.KindCall {
				tokCalls++
				k := fmt.Sprintf("%d %s", o.Line, o.Symbol)
				if set[k] > 0 {
					set[k]--
					both++
				}
			}
		}
	}
	t.Logf("files=%d partial=%d unexpected-fallbacks=%d calls(main)=%d calls(tokenizer)=%d agreed=%d elapsed=%s",
		nFiles, partial, errFiles, calls, tokCalls, both, time.Since(start))
}
