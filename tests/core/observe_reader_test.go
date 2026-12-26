package core_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"encrypinv/internal/core/observe"
)

// observeToyReader is a deliberately tiny reader used to exercise the contract: it
// reports `name(...)` calls with string-literal arguments and skips `//`
// comment lines. It holds no algorithm knowledge.
func observeToyReader() observe.Reader {
	return observe.ReaderFunc(func(ctx context.Context, f observe.File) ([]observe.Observation, error) {
		var out []observe.Observation
		for i, line := range strings.Split(string(f.Content), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			open := strings.Index(line, "(")
			end := strings.LastIndex(line, ")")
			if open <= 0 || end < open {
				continue
			}
			o := f.New(observe.KindCall, i+1, strings.Index(line, strings.TrimSpace(line[:open]))+1)
			o.Symbol = strings.TrimSpace(line[:open])
			arg := strings.TrimSpace(line[open+1 : end])
			if strings.HasPrefix(arg, `"`) && strings.HasSuffix(arg, `"`) && len(arg) >= 2 {
				o.Args = []observe.Arg{{Kind: observe.ArgLiteral, Value: arg[1 : len(arg)-1], LitType: observe.LitString}}
			} else if arg != "" {
				o.Args = []observe.Arg{{Kind: observe.ArgExpression, Value: observe.ClipRaw(arg)}}
			}
			o.Raw = observe.ClipRaw(line)
			out = append(out, o)
		}
		observe.Sort(out)
		return out, nil
	})
}

func TestObserveFileNewFillsIdentity(t *testing.T) {
	t.Parallel()
	f := observe.File{Path: "src/a.c", Lang: "c"}
	o := f.New(observe.KindImport, 4, 2)
	if o.Kind != observe.KindImport || o.Lang != "c" || o.File != "src/a.c" || o.Line != 4 || o.Col != 2 {
		t.Fatalf("New = %+v", o)
	}
}

func TestObserveCheckedAcceptsAGoodReader(t *testing.T) {
	t.Parallel()
	f := observe.File{Path: "x/a.txt", Lang: "toy", Content: []byte("// skipped(\"no\")\nfoo(\"bar\")\nbaz(1+2)\n")}
	obs, err := observe.Checked(observeToyReader()).Read(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 {
		t.Fatalf("got %d observations, want 2 (the comment line must not be read): %+v", len(obs), obs)
	}
	if obs[0].Symbol != "foo" || obs[0].Args[0].Value != "bar" || obs[0].Args[0].LitType != observe.LitString {
		t.Errorf("first observation = %+v", obs[0])
	}
	if obs[1].Args[0].Kind != observe.ArgExpression {
		t.Errorf("second observation args = %+v", obs[1].Args)
	}
}

func TestObserveCheckedRejectsBadOutput(t *testing.T) {
	t.Parallel()
	f := observe.File{Path: "a.c", Lang: "c"}
	good := observe.Observation{Kind: observe.KindLiteral, Lang: "c", File: "a.c", Line: 2, Value: "x"}
	tests := []struct {
		name string
		out  []observe.Observation
		want string
	}{
		{"invalid observation", []observe.Observation{{Kind: "nope", Lang: "c", File: "a.c", Line: 1}}, "invalid kind"},
		{"wrong file", []observe.Observation{{Kind: observe.KindLiteral, Lang: "c", File: "b.c", Line: 1}}, "labelled"},
		{"wrong lang", []observe.Observation{{Kind: observe.KindLiteral, Lang: "java", File: "a.c", Line: 1}}, "labelled"},
		{"out of order", []observe.Observation{good, {Kind: observe.KindLiteral, Lang: "c", File: "a.c", Line: 1, Value: "y"}}, "canonical order"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := observe.ReaderFunc(func(context.Context, observe.File) ([]observe.Observation, error) { return tt.out, nil })
			_, err := observe.Checked(r).Read(context.Background(), f)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestObserveCheckedPassesReaderErrorsThrough(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	r := observe.ReaderFunc(func(context.Context, observe.File) ([]observe.Observation, error) { return nil, boom })
	if _, err := observe.Checked(r).Read(context.Background(), observe.File{Path: "a.c", Lang: "c"}); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
}

func TestObserveReadersDispatch(t *testing.T) {
	t.Parallel()
	rs := observe.Readers{"toy": observeToyReader()}
	obs, err := rs.Read(context.Background(), observe.File{Path: "a.txt", Lang: "toy", Content: []byte("f(\"x\")")})
	if err != nil || len(obs) != 1 {
		t.Fatalf("toy: %v %v", obs, err)
	}
	_, err = rs.Read(context.Background(), observe.File{Path: "a.zig", Lang: "zig"})
	if !errors.Is(err, observe.ErrNoReader) || !strings.Contains(err.Error(), "zig") {
		t.Fatalf("unknown language: err = %v, want ErrNoReader naming the language", err)
	}
	if _, err := (observe.Readers{"nil": nil}).Read(context.Background(), observe.File{Lang: "nil"}); !errors.Is(err, observe.ErrNoReader) {
		t.Fatalf("nil reader must count as missing, err = %v", err)
	}
}

func TestObserveReadersHonourCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rs := observe.Readers{"toy": observeToyReader()}
	if _, err := rs.Read(ctx, observe.File{Path: "a.txt", Lang: "toy", Content: []byte("f(\"x\")")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	// the toy reader itself checks ctx inside its loop
	if _, err := observeToyReader().Read(ctx, observe.File{Path: "a.txt", Lang: "toy", Content: []byte("f(\"x\")")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("reader ignored cancellation: %v", err)
	}
}

// A reader must survive hostile bytes. The toy reader stands in for the
// contract here; real readers add their own fuzz tests.
func TestObserveToyReaderSurvivesHostileInput(t *testing.T) {
	t.Parallel()
	inputs := [][]byte{nil, {}, []byte("\xef\xbb\xbf"), []byte("(\xff\xfe)"), []byte(strings.Repeat("(", 10000)), []byte("a\r\n(\"x\"\r\n)"), {0, 0, 0}}
	for i, in := range inputs {
		obs, err := observe.Checked(observeToyReader()).Read(context.Background(), observe.File{Path: "a.txt", Lang: "toy", Content: in})
		if err != nil {
			t.Errorf("input %d: %v (obs %v)", i, err, obs)
		}
	}
}
