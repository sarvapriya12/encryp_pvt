package commands_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/commands"
)

// The score tests drive the real command against the small corpus and the
// golden findings files kept under tests/core/testdata/score.
var (
	scoreCorpus = filepath.Join("..", "core", "testdata", "score", "corpus")
	scoreFiles  = filepath.Join("..", "core", "testdata", "score")
)

func scoreRun(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	env := &commands.Env{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb,
		Getenv: func(string) string { return "" },
	}
	code := commands.Run(context.Background(), args, env)
	return result{code, out.String(), errb.String()}
}

func TestScorePerfectJSON(t *testing.T) {
	r := scoreRun(t, "", "score", "--truth", scoreCorpus, "--findings", filepath.Join(scoreFiles, "perfect.findings.json"), "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	var rep struct {
		Mode    string `json:"mode"`
		Overall struct {
			TP, FP, FN int
			Precision  *float64
			Recall     *float64
		}
	}
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	if rep.Mode != "strict" || rep.Overall.TP != 8 || rep.Overall.FP != 0 || rep.Overall.FN != 0 ||
		rep.Overall.Precision == nil || *rep.Overall.Precision != 1 || *rep.Overall.Recall != 1 {
		t.Fatalf("%+v", rep)
	}
	if r.err != "" {
		t.Errorf("stderr must be empty: %q", r.err)
	}
}

// The report is exit 0 whatever the scores are.
func TestScoreExitZeroWhateverTheScore(t *testing.T) {
	for _, f := range []string{"empty", "noisy", "nearmiss"} {
		r := scoreRun(t, "", "score", "--truth", scoreCorpus, "--findings", filepath.Join(scoreFiles, f+".findings.json"))
		if r.code != 0 {
			t.Errorf("%s: exit %d: %s", f, r.code, r.err)
		}
		if !strings.Contains(r.stdout, "headline number") || !strings.Contains(r.stdout, "Overall (micro)") {
			t.Errorf("%s: text report incomplete:\n%s", f, r.stdout)
		}
	}
}

func TestScoreLenientAndDetailsAndBootstrap(t *testing.T) {
	r := scoreRun(t, "", "score", "--findings", filepath.Join(scoreFiles, "noisy.findings.json"), "--lenient", "--details", "--bootstrap", "100", "--truth", scoreCorpus)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	for _, want := range []string{"NOT the headline", "False positives", "Bootstrap 95%"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("missing %q:\n%s", want, r.stdout)
		}
	}
}

func TestScoreFindingsFromStdin(t *testing.T) {
	in := `{"schema":"encryp-inv/findings/v0","findings":[]}`
	r := scoreRun(t, in, "score", "--truth", scoreCorpus, "--findings", "-", "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"tp": 0`) {
		t.Fatalf("exit %d: %s\n%s", r.code, r.err, r.stdout)
	}
}

func TestScoreDeterministicOutput(t *testing.T) {
	args := []string{"score", "--truth", scoreCorpus, "--findings", filepath.Join(scoreFiles, "noisy.findings.json"), "--json", "--bootstrap", "50"}
	a, b := scoreRun(t, "", args...), scoreRun(t, "", args...)
	if a.stdout != b.stdout || a.stdout == "" {
		t.Fatal("score output must be identical across runs")
	}
	if strings.Contains(a.stdout, "testdata") || strings.Contains(a.stdout, scoreCorpus) {
		t.Error("the report must not contain the input paths")
	}
}

func TestScoreInvalidInputIsExit2(t *testing.T) {
	good := filepath.Join(scoreFiles, "perfect.findings.json")
	cases := []struct {
		name  string
		stdin string
		args  []string
	}{
		{"no flags", "", []string{"score"}},
		{"no findings", "", []string{"score", "--truth", scoreCorpus}},
		{"no truth", "", []string{"score", "--findings", good}},
		{"truth missing", "", []string{"score", "--truth", filepath.Join(scoreFiles, "nope"), "--findings", good}},
		{"truth without labels", "", []string{"score", "--truth", scoreFiles + "/corpus/tools", "--findings", good}},
		{"findings missing", "", []string{"score", "--truth", scoreCorpus, "--findings", filepath.Join(scoreFiles, "nope.json")}},
		{"findings not json", "{", []string{"score", "--truth", scoreCorpus, "--findings", "-"}},
		{"findings wrong schema", `{"schema":"x","findings":[]}`, []string{"score", "--truth", scoreCorpus, "--findings", "-"}},
		{"findings outside corpus", `{"schema":"encryp-inv/findings/v0","findings":[{"rule":"r","file":"zzz/a.py","line":1,"status":"unknown"}]}`,
			[]string{"score", "--truth", scoreCorpus, "--findings", "-"}},
		{"unknown flag", "", []string{"score", "--truth", scoreCorpus, "--findings", good, "--nope"}},
		{"stray argument", "", []string{"score", "--truth", scoreCorpus, "--findings", good, "extra"}},
		{"negative bootstrap", "", []string{"score", "--truth", scoreCorpus, "--findings", good, "--bootstrap", "-1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := scoreRun(t, c.stdin, c.args...)
			if r.code != commands.ExitUsage {
				t.Fatalf("exit %d, want 2\nstdout: %s\nstderr: %s", r.code, r.stdout, r.err)
			}
			if r.stdout != "" {
				t.Errorf("an invalid run must print nothing on stdout: %q", r.stdout)
			}
			if !strings.Contains(r.err, "error:") {
				t.Errorf("stderr: %q", r.err)
			}
		})
	}
}

func TestScoreHelp(t *testing.T) {
	r := scoreRun(t, "", "score", "--help")
	if r.code != 0 || !strings.Contains(r.stdout, "--lenient") || !strings.Contains(r.stdout, "--truth") {
		t.Fatalf("exit %d\n%s", r.code, r.stdout)
	}
}
