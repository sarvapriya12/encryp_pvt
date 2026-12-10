package core_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/signals"
)

// Fixtures: tests/core/testdata/signals. Source files (go, python, java) go
// through the real readers. Languages whose reader is not in this tree yet (c,
// cpp, javascript, typescript, rust, csharp, config) and constructs the
// readers do not emit yet are written as observations in obs/*.json, in the
// shape the observe package documents. expect.json lists, per file, the exact
// set of signal hits (line, signal, pattern); a file with no hits is a negative
// fixture for the signals it names.

const signalsDir = "testdata/signals"

type signalsHit struct {
	Line    int    `json:"line"`
	Signal  string `json:"signal"`
	Pattern string `json:"pattern"`
}

type signalsExpectFile struct {
	File        string       `json:"file"`
	Context     string       `json:"context,omitempty"`
	Covered     []int        `json:"covered,omitempty"`
	Hits        []signalsHit `json:"hits"`
	NegativeFor []string     `json:"negative_for,omitempty"`
}

func signalsExpect(t *testing.T) []signalsExpectFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(signalsDir, "expect.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Files []signalsExpectFile `json:"files"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("expect.json: %v", err)
	}
	return f.Files
}

func signalsEngine(t *testing.T) (*signals.Engine, *knowledge.KB) {
	t.Helper()
	kb := knLoad(t)
	e, err := signals.New(kb)
	if err != nil {
		t.Fatal(err)
	}
	return e, kb
}

// signalsObservations reads one fixture into observations of that file.
func signalsObservations(t *testing.T, rel string) []observe.Observation {
	t.Helper()
	path := filepath.Join(signalsDir, filepath.FromSlash(rel))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(rel, "obs/") {
		var obs []observe.Observation
		if err := json.Unmarshal(b, &obs); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		for i := range obs {
			obs[i].File = rel
			if err := obs[i].Validate(); err != nil {
				t.Fatalf("%s: observation %d: %v", rel, i, err)
			}
		}
		observe.Sort(obs)
		return obs
	}
	lang := strings.SplitN(rel, "/", 2)[0]
	rd := scan.DefaultReaders()[lang]
	if rd == nil {
		t.Fatalf("%s: no reader for %s", rel, lang)
	}
	obs, err := rd.Read(context.Background(), observe.File{Path: rel, Lang: lang, Content: b})
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	observe.Sort(obs)
	return obs
}

func signalsRun(t *testing.T, e *signals.Engine, f signalsExpectFile) []signals.Hit {
	t.Helper()
	obs := signalsObservations(t, f.File)
	var covered signals.Covered
	if len(f.Covered) > 0 {
		set := map[int]bool{}
		for _, l := range f.Covered {
			set[l] = true
		}
		covered = func(line int) bool { return set[line] }
	}
	return e.MatchFileHits(obs, f.Context, covered)
}

func signalsKey(h signalsHit) string { return fmt.Sprintf("%05d %s %s", h.Line, h.Signal, h.Pattern) }

func TestSignalsFixtures(t *testing.T) {
	e, _ := signalsEngine(t)
	for _, f := range signalsExpect(t) {
		t.Run(f.File, func(t *testing.T) {
			var got, want []string
			for _, h := range signalsRun(t, e, f) {
				got = append(got, signalsKey(signalsHit{h.Finding.Line, h.Signal, h.Pattern}))
				if err := h.Finding.Validate(); len(err) != 0 {
					t.Errorf("invalid finding: %v", err)
				}
			}
			for _, h := range f.Hits {
				want = append(want, signalsKey(h))
			}
			sort.Strings(got)
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("hits differ\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
			}
		})
	}
}

// Every signal has a positive and a negative fixture, and every pattern fires
// somewhere in the fixtures: no rule in the data is untested.
func TestSignalsEveryRuleAndPatternIsExercised(t *testing.T) {
	_, kb := signalsEngine(t)
	pos := map[string]bool{}
	pat := map[string]bool{}
	neg := map[string]bool{}
	for _, f := range signalsExpect(t) {
		for _, h := range f.Hits {
			pos[h.Signal] = true
			pat[h.Signal+"/"+h.Pattern] = true
		}
		if len(f.Hits) == 0 {
			for _, s := range f.NegativeFor {
				neg[s] = true
			}
		}
	}
	for _, s := range kb.Signals() {
		if len(s.Patterns) == 0 {
			continue
		}
		if !pos[s.ID] {
			t.Errorf("%s: no positive fixture", s.ID)
		}
		if !neg[s.ID] {
			t.Errorf("%s: no negative fixture (a file with no hits and negative_for naming it)", s.ID)
		}
		for _, p := range s.Patterns {
			if !pat[s.ID+"/"+p.ID] {
				t.Errorf("%s/%s: pattern never fires in the fixtures", s.ID, p.ID)
			}
		}
	}
}

// A negative fixture must not be vacuous: it names only real signals.
func TestSignalsNegativeForNamesRealSignals(t *testing.T) {
	_, kb := signalsEngine(t)
	known := map[string]bool{}
	for _, s := range kb.Signals() {
		known[s.ID] = true
	}
	for _, f := range signalsExpect(t) {
		for _, s := range f.NegativeFor {
			if !known[s] {
				t.Errorf("%s: negative_for names unknown signal %s", f.File, s)
			}
		}
	}
}

func signalsFindings(t *testing.T, f signalsExpectFile) []finding.Finding {
	e, _ := signalsEngine(t)
	var out []finding.Finding
	for _, h := range signalsRun(t, e, f) {
		out = append(out, h.Finding)
	}
	return out
}
