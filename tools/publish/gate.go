package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The release gate: a release is refused while shipped files still contain
// text that marks them unfinished (a template address, a reserved ".invalid"
// host, an unfilled installer marker). The rules are data, so another product
// reuses the gate by pointing PUBLISH_GATE_FILE at its own file.

//go:embed gate_rules.json
var defaultGateRules []byte

type gateAllow struct {
	File string `json:"file"`
	Text string `json:"text"`
	Why  string `json:"why"`
}

type gateScope struct {
	Files  []string    `json:"files"`
	Forbid []string    `json:"forbid"`
	Allow  []gateAllow `json:"allow"`
}

type gateRules struct {
	Source gateScope `json:"source"`
	Site   gateScope `json:"site"`
}

// loadGate reads the rules from path, or the built-in ones when path is empty.
func loadGate(path string) (gateRules, error) {
	raw := defaultGateRules
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return gateRules{}, fmt.Errorf("gate rules: %w", err)
		}
		raw = b
	}
	var g gateRules
	if err := json.Unmarshal(raw, &g); err != nil {
		return gateRules{}, fmt.Errorf("gate rules: %w", err)
	}
	for _, a := range append(append([]gateAllow{}, g.Source.Allow...), g.Site.Allow...) {
		if a.File == "" || a.Text == "" || strings.TrimSpace(a.Why) == "" {
			return gateRules{}, fmt.Errorf("gate rules: an allow entry needs file, text and why: %+v", a)
		}
	}
	return g, nil
}

// check returns one line for every forbidden text found in the files of root
// that match the scope, in a stable order. An allow entry removes a finding
// only when both its file and its text match.
func (s gateScope) check(root string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, pat := range s.Files {
		matches, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(pat)))
		if err != nil {
			return nil, fmt.Errorf("gate rules: pattern %q: %w", pat, err)
		}
		for _, m := range matches {
			rel, err := filepath.Rel(root, m)
			if err != nil {
				return nil, err
			}
			rel = filepath.ToSlash(rel)
			if seen[rel] {
				continue
			}
			seen[rel] = true
			b, err := os.ReadFile(m)
			if err != nil {
				continue // a folder, or a file that vanished: nothing to check
			}
			text := string(b)
			for _, bad := range s.Forbid {
				if !strings.Contains(text, bad) || s.allowed(rel, text, bad) {
					continue
				}
				out = append(out, fmt.Sprintf("%s still contains %q", rel, bad))
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// allowed reports whether every occurrence of bad in text sits inside an
// allowed text of this file (for example "feedback.example.invalid" covers
// the ".invalid" inside it).
func (s gateScope) allowed(file, text, bad string) bool {
	rest := text
	for _, a := range s.Allow {
		if a.File == file && strings.Contains(a.Text, bad) {
			rest = strings.ReplaceAll(rest, a.Text, "")
		}
	}
	return !strings.Contains(rest, bad)
}

// gateSource runs the source rules on the repository. A rehearsal only warns.
func (a *app) gateSource(root string) error {
	g, err := loadGate(a.cfg.GateFile)
	if err != nil {
		return err
	}
	found, err := g.Source.check(root)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		a.logf("release gate: no unfinished placeholders in the shipped files")
		return nil
	}
	if a.cfg.Rehearsal {
		for _, f := range found {
			a.logf("warning (rehearsal): %s", f)
		}
		return nil
	}
	return fmt.Errorf("the release gate found unfinished placeholders:\n  %s", strings.Join(found, "\n  "))
}

// gateSite runs the site rules on a folder that is about to be deployed.
func (a *app) gateSite(dir string) error {
	g, err := loadGate(a.cfg.GateFile)
	if err != nil {
		return err
	}
	found, err := g.Site.check(dir)
	if err != nil {
		return err
	}
	if len(found) > 0 {
		return fmt.Errorf("the folder to deploy is unfinished:\n  %s", strings.Join(found, "\n  "))
	}
	return nil
}
