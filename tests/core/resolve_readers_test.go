package core_test

import (
	"context"
	"strings"
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/c"
	"encrypinv/internal/core/readers/cpp"
	"encrypinv/internal/core/readers/csharp"
	golang "encrypinv/internal/core/readers/golang"
	"encrypinv/internal/core/readers/java"
	"encrypinv/internal/core/readers/js"
	"encrypinv/internal/core/readers/python"
	"encrypinv/internal/core/readers/rust"
	"encrypinv/internal/core/readers/ts"
	"encrypinv/internal/core/resolve"
)

// The readers report definitions and assignments (Stage 08). These tests pin
// the facts the resolver relies on.

func resolveReadObs(t *testing.T, r observe.Reader, name, lang, src string) []observe.Observation {
	t.Helper()
	obs, err := observe.Checked(r).Read(context.Background(), observe.File{Path: name, Lang: lang, Content: []byte(src)})
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

func resolveKind(obs []observe.Observation, k observe.Kind, symbol string) []observe.Observation {
	var out []observe.Observation
	for _, o := range obs {
		if o.Kind == k && o.Symbol == symbol {
			out = append(out, o)
		}
	}
	return out
}

func resolveArgValues(o observe.Observation) string {
	var vs []string
	for _, a := range o.Args {
		vs = append(vs, a.Value)
	}
	return strings.Join(vs, ",")
}

func TestResolveReadersDefinitionsPython(t *testing.T) {
	t.Parallel()
	obs := resolveReadObs(t, python.New(), "m.py", "python", `import hashlib


def top(a, b=1, *rest, **kw):
    x = a
    return hashlib.new(x)


class C:
    def meth(self, algo):
        y = algo
        return hashlib.new(algo)
`)
	d := resolveKind(obs, observe.KindDefinition, "top")
	if len(d) != 1 || d[0].Function != "top" || d[0].Class != "" || d[0].Line != 4 {
		t.Fatalf("top: %+v", d)
	}
	if got := resolveArgValues(d[0]); got != "a,b,*rest,**kw" {
		t.Errorf("params %q", got)
	}
	m := resolveKind(obs, observe.KindDefinition, "meth")
	if len(m) != 1 || m[0].Class != "C" || m[0].Value != "method" || resolveArgValues(m[0]) != "self,algo" {
		t.Fatalf("meth: %+v", m)
	}
	a := resolveKind(obs, observe.KindAssignment, "x")
	if len(a) != 1 || a[0].Function != "top" || len(a[0].Args) != 1 || a[0].Args[0].Value != "a" {
		t.Fatalf("assignment x: %+v", a)
	}
	if c := resolveKind(obs, observe.KindCall, "hashlib.new"); len(c) != 2 || c[1].Class != "C" || c[1].Function != "meth" {
		t.Errorf("call class/function: %+v", c)
	}
}

func TestResolveReadersDefinitionsGo(t *testing.T) {
	t.Parallel()
	obs := resolveReadObs(t, golang.New(), "m.go", "go", `package m

import "crypto/sha1"

type T struct{}

func (t *T) Sum(data []byte, n int) {
	x := data
	_ = sha1.Sum(x)
}

func Free(a ...string) {}
`)
	d := resolveKind(obs, observe.KindDefinition, "Sum")
	if len(d) != 1 || d[0].Class != "T" || d[0].Value != "method" || resolveArgValues(d[0]) != "data,n" {
		t.Fatalf("Sum: %+v", d)
	}
	if f := resolveKind(obs, observe.KindDefinition, "Free"); len(f) != 1 || f[0].Class != "" || f[0].Value != "" {
		t.Fatalf("Free: %+v", f)
	}
	a := resolveKind(obs, observe.KindAssignment, "x")
	if len(a) != 1 || a[0].Function != "T.Sum" || a[0].Class != "T" || a[0].Args[0].Value != "data" {
		t.Fatalf("assignment x: %+v", a)
	}
}

func TestResolveReadersDefinitionsJava(t *testing.T) {
	t.Parallel()
	src := `package p;

public class A {
    static class B {
        void inner(String s) {
            String t = s;
        }
    }

    public byte[] go(String algo, byte[] d) throws Exception {
        String n = algo;
        return null;
    }
}
`
	obs := resolveReadObs(t, java.Reader{}, "A.java", "java", src)
	g := resolveKind(obs, observe.KindDefinition, "go")
	if len(g) != 1 || g[0].Class != "A" || g[0].Value != "method" || resolveArgValues(g[0]) != "algo,d" {
		t.Fatalf("go: %+v", g)
	}
	in := resolveKind(obs, observe.KindDefinition, "inner")
	if len(in) != 1 || in[0].Class != "A.B" {
		t.Fatalf("inner: %+v", in)
	}
	if a := resolveKind(obs, observe.KindAssignment, "n"); len(a) != 1 || a[0].Function != "go" || a[0].Args[0].Value != "algo" {
		t.Fatalf("assignment n: %+v", a)
	}
}

// fakeSinks binds one symbol, reading argument 0.
type resolveFakeSinks struct{ symbol string }

func (s resolveFakeSinks) Reads(lang, symbol string, _ ...string) []resolve.ArgRead {
	if symbol == s.symbol {
		return []resolve.ArgRead{{Arg: 0}}
	}
	return nil
}

func TestResolveSummarizeFindsWrappersWithAFakeSinkTable(t *testing.T) {
	t.Parallel()
	// "thing.make" is not a library the knowledge base knows: Summarize works
	// from the sink table it is handed and nothing else.
	obs := resolveReadObs(t, python.New(), "w.py", "python", `import thing


def wrap(kind):
    return thing.make(kind)


def fixed():
    return thing.make("a")


def reassigned(kind):
    kind = "z"
    return thing.make(kind)
`)
	sum := resolve.Summarize("w.py", "python", obs, resolveFakeSinks{symbol: "thing.make"})
	got := map[string]bool{}
	for _, d := range sum.Defs {
		got[d.Name] = d.IsWrapper()
	}
	want := map[string]bool{"wrap": true, "fixed": false, "reassigned": false}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("IsWrapper(%s) = %v, want %v (all: %v)", k, got[k], v, got)
		}
	}
	none := resolve.Summarize("w.py", "python", obs, resolveFakeSinks{symbol: "other.thing"})
	for _, d := range none.Defs {
		if d.IsWrapper() {
			t.Errorf("%s is a wrapper without a sink", d.Name)
		}
	}
}

func TestResolveReadersDefinitionsCfamily(t *testing.T) {
	t.Parallel()

	jsObs := resolveReadObs(t, js.New(), "a.js", "javascript", `
function digest({opts}, alg, ...rest) {
	if (alg) {
		return crypto.createHash(alg);
	} else if (rest) {
		return null;
	}
}
function dup(a) { return a; }
function dup(b) { return b; }
`)
	if d := resolveKind(jsObs, observe.KindDefinition, "digest"); len(d) != 1 || d[0].Function != "digest" || resolveArgValues(d[0]) != "?,alg,...rest" {
		t.Fatalf("js digest: %+v", d)
	}
	if d := resolveKind(jsObs, observe.KindDefinition, "if"); len(d) != 0 {
		t.Errorf("control-flow keyword emitted as definition: %+v", d)
	}
	if d := resolveKind(jsObs, observe.KindDefinition, "dup"); len(d) != 0 {
		t.Errorf("duplicate definition emitted: %+v", d)
	}

	tsObs := resolveReadObs(t, ts.New(), "a.ts", "typescript", `
function decl(a: string): void;
export function wrap(alg: Map<string, number>, d: Uint8Array = [] as any) {
	return crypto.createHash(alg);
}
`)
	if d := resolveKind(tsObs, observe.KindDefinition, "decl"); len(d) != 0 {
		t.Errorf("declaration without body emitted: %+v", d)
	}
	if d := resolveKind(tsObs, observe.KindDefinition, "wrap"); len(d) != 1 || resolveArgValues(d[0]) != "alg,d" {
		t.Fatalf("ts wrap: %+v", d)
	}

	rustObs := resolveReadObs(t, rust.New(), "a.rs", "rust", `
pub fn helper(&mut self, mut alg: String, (x, y): (i32, i32)) -> i32 {
	0
}
`)
	if d := resolveKind(rustObs, observe.KindDefinition, "helper"); len(d) != 1 || resolveArgValues(d[0]) != "self,alg,?" {
		t.Fatalf("rust helper: %+v", d)
	}

	cObs := resolveReadObs(t, c.New(), "a.c", "c", `
const EVP_MD *pick(const char *n);
static const EVP_MD *pick(const char *n) { return EVP_get_digestbyname(n); }
void empty(void) {}
`)
	if d := resolveKind(cObs, observe.KindDefinition, "pick"); len(d) != 1 || d[0].Value != "static" || resolveArgValues(d[0]) != "n" {
		t.Fatalf("c pick: %+v", d)
	}
	if d := resolveKind(cObs, observe.KindDefinition, "empty"); len(d) != 1 || len(d[0].Args) != 0 {
		t.Fatalf("c empty(void): %+v", d)
	}

	cppObs := resolveReadObs(t, cpp.New(), "a.cpp", "cpp", `
void gen(const std::vector<int>& data, int bits = 1024) {}
`)
	if d := resolveKind(cppObs, observe.KindDefinition, "gen"); len(d) != 1 || d[0].Value != "" || resolveArgValues(d[0]) != "data,bits" {
		t.Fatalf("cpp gen: %+v", d)
	}

	csObs := resolveReadObs(t, csharp.New(), "A.cs", "csharp", `
class C {
	public void Gen([NotNull] string alg, int bits = 2048) {}
}
`)
	if d := resolveKind(csObs, observe.KindDefinition, "Gen"); len(d) != 1 || resolveArgValues(d[0]) != "alg,bits" {
		t.Fatalf("csharp Gen: %+v", d)
	}
}
