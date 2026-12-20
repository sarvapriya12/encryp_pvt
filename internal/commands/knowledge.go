package commands

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
)

const knowledgeUsage = `Usage: encrypp-inv knowledge <subcommand> [flags]

  list                 list every entity in the knowledge base
  resolve <name>       resolve a complete name or alias to an entity (exit 1 if unknown)
  show <name>          entity, parts, replacements per role and policy rules (exit 1 if unknown)
  stale                list entries whose review date has passed
  check                validate the data, its aliases and OIDs, the lock file and staleness (exit 1 on a problem)
  lock                 write LOCK.json (SHA-256 of every data file) after the data was reviewed

Flags:
  --json               print JSON instead of text
  --in <ecosystem>     resolve/show: the name is used in one ecosystem (jca, jose, tls, ssh, openssl, ...)
  --profile <id>       show: policy profile for the rules (default nist)
  --include-unverified show: also list policy rules whose source was not read in primary form
  --dir <path>         check/lock: data directory on disk (check defaults to the embedded data, lock to data/knowledge)
  --fail-on-stale      check: stale review dates are problems, not warnings`

func knowledgeCommand() Command {
	return Command{
		Name: "knowledge", Summary: "inspect the cryptography knowledge base", Usage: knowledgeUsage,
		Run: func(ctx context.Context, env *Env, args []string) error {
			fl := flag.NewFlagSet("knowledge", flag.ContinueOnError)
			asJSON := fl.Bool("json", false, "print JSON")
			eco := fl.String("in", "", "ecosystem the name is used in")
			profile := fl.String("profile", "nist", "policy profile")
			includeUnverified := fl.Bool("include-unverified", false, "include unverified policy rules")
			dir := fl.String("dir", "", "data directory on disk")
			failOnStale := fl.Bool("fail-on-stale", false, "treat stale entries as problems")
			pos, err := parse(fl, args, knowledgeUsage, env.Stdout)
			if err != nil {
				return err
			}
			if len(pos) == 0 {
				return usageErrorf("knowledge needs a subcommand: list, resolve, show, stale, check or lock")
			}
			switch pos[0] {
			case "check":
				if len(pos) != 1 {
					return usageErrorf("usage: encrypp-inv knowledge check [--dir <path>] [--fail-on-stale] [--json]")
				}
				return knowledgeCheck(env, *dir, *failOnStale, *asJSON)
			case "lock":
				if len(pos) != 1 {
					return usageErrorf("usage: encrypp-inv knowledge lock [--dir <path>]")
				}
				return knowledgeLock(env, *dir)
			}
			kb, err := knowledge.Load(ActiveKnowledge(env))
			if err != nil {
				return fmt.Errorf("loading knowledge base: %w", err)
			}
			switch pos[0] {
			case "list":
				return knowledgeList(env, kb, *asJSON)
			case "resolve":
				if len(pos) != 2 {
					return usageErrorf("usage: encrypp-inv knowledge resolve <name>")
				}
				return knowledgeResolve(env, kb, pos[1], *eco, *asJSON)
			case "show":
				if len(pos) != 2 {
					return usageErrorf("usage: encrypp-inv knowledge show <name>")
				}
				return knowledgeShow(env, kb, pos[1], *eco, *profile, *includeUnverified, *asJSON)
			case "stale":
				return knowledgeStale(env, kb, *asJSON)
			default:
				return usageErrorf("unknown knowledge subcommand %q", pos[0])
			}
		},
	}
}

func writeJSON(env *Env, v any) error {
	enc := json.NewEncoder(env.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func knowledgeList(env *Env, kb *knowledge.KB, asJSON bool) error {
	ids := kb.IDs()
	if asJSON {
		out := make([]knowledge.Entity, 0, len(ids))
		for _, id := range ids {
			e, _ := kb.Entity(id)
			out = append(out, e)
		}
		return writeJSON(env, out)
	}
	for _, id := range ids {
		e, _ := kb.Entity(id)
		fmt.Fprintf(env.Stdout, "%-16s %-20s quantum=%s\n", e.ID, e.Type, orDash(e.Quantum))
	}
	return nil
}

func lookup(kb *knowledge.KB, name, eco string) (knowledge.Entity, bool) {
	if eco != "" {
		return kb.ResolveIn(eco, name)
	}
	return kb.Resolve(name)
}

func knowledgeResolve(env *Env, kb *knowledge.KB, name, eco string, asJSON bool) error {
	e, ok := lookup(kb, name, eco)
	if !ok {
		// Unknown is a real answer. The tool never guesses a near match.
		if asJSON {
			_ = writeJSON(env, map[string]any{"name": name, "resolved": false})
		}
		return &FindingsError{Msg: fmt.Sprintf("%q is not in the knowledge base (not guessed)", name)}
	}
	if asJSON {
		return writeJSON(env, map[string]any{"name": name, "resolved": true, "entity": e})
	}
	fmt.Fprintf(env.Stdout, "%s  type=%s quantum=%s status=%v\n", e.ID, e.Type, orDash(e.Quantum), e.Status)
	if parts := kb.Parts(e.ID); len(parts) > 0 {
		for _, p := range parts {
			fmt.Fprintf(env.Stdout, "  made of %s (as %s)\n", p.Entity, p.Role)
		}
	}
	return nil
}

type showOut struct {
	Entity       knowledge.Entity        `json:"entity"`
	Names        []string                `json:"names"`
	Ancestors    []string                `json:"ancestors,omitempty"`
	Children     []string                `json:"children,omitempty"`
	Parts        []knowledge.Part        `json:"parts,omitempty"`
	Quantum      string                  `json:"effective_quantum,omitempty"`
	Replacements []knowledge.Replacement `json:"replacements,omitempty"`
	Profile      string                  `json:"profile"`
	Rules        []knowledge.Rule        `json:"rules,omitempty"`
}

func knowledgeShow(env *Env, kb *knowledge.KB, name, eco, profile string, includeUnverified, asJSON bool) error {
	e, ok := lookup(kb, name, eco)
	if !ok {
		if asJSON {
			_ = writeJSON(env, map[string]any{"name": name, "resolved": false})
		}
		return &FindingsError{Msg: fmt.Sprintf("%q is not in the knowledge base (not guessed)", name)}
	}
	if _, ok := kb.Profile(profile); !ok {
		return usageErrorf("unknown policy profile %q (known: %s)", profile, strings.Join(kb.Profiles(), ", "))
	}
	out := showOut{
		Entity: e, Names: kb.Names(e.ID), Ancestors: kb.Ancestors(e.ID), Children: kb.Children(e.ID),
		Parts: kb.Parts(e.ID), Quantum: kb.EffectiveQuantum(e.ID), Replacements: kb.ReplacementsFor(e.ID),
		Profile: profile,
		Rules:   kb.RulesFor(profile, e.ID, "", knowledge.RuleOptions{IncludeUnverified: includeUnverified}),
	}
	if asJSON {
		return writeJSON(env, out)
	}
	w := env.Stdout
	fmt.Fprintf(w, "%s  (%s)\n", e.ID, e.Type)
	if len(out.Ancestors) > 0 {
		fmt.Fprintf(w, "  parents:    %s\n", strings.Join(out.Ancestors, " > "))
	}
	if len(out.Children) > 0 {
		fmt.Fprintf(w, "  children:   %s\n", strings.Join(out.Children, ", "))
	}
	fmt.Fprintf(w, "  quantum:    %s\n", orDash(out.Quantum))
	if len(e.Status) > 0 {
		fmt.Fprintf(w, "  status:     %s\n", strings.Join(e.Status, ", "))
	}
	if e.SecurityBits > 0 {
		fmt.Fprintf(w, "  security:   %d bits\n", e.SecurityBits)
	}
	if len(e.OIDs) > 0 {
		fmt.Fprintf(w, "  oids:       %s\n", strings.Join(e.OIDs, ", "))
	}
	fmt.Fprintf(w, "  names:      %s\n", strings.Join(out.Names, ", "))
	if e.Notes != "" {
		fmt.Fprintf(w, "  notes:      %s\n", e.Notes)
	}
	if e.Verify {
		fmt.Fprintf(w, "  VERIFY:     at least one fact is not confirmed against a primary source (excluded from verdicts by default)\n")
	}
	for _, p := range out.Parts {
		fmt.Fprintf(w, "  made of:    %s (as %s)\n", p.Entity, p.Role)
	}
	for _, r := range out.Replacements {
		inherited := ""
		if r.From != e.ID {
			inherited = " (inherited from " + r.From + ")"
		}
		mark := ""
		if r.Verify {
			mark = " [verify]"
		}
		fmt.Fprintf(w, "  replace as %-9s -> %s%s%s\n", r.Role, strings.Join(r.To, ", "), inherited, mark)
	}
	for _, r := range out.Rules {
		role := ""
		if r.Role != "" {
			role = " as " + r.Role
		}
		val := ""
		if r.Value > 0 {
			val = fmt.Sprintf(" %d", r.Value)
		}
		status := ""
		if !r.Verified() {
			status = " [unverified]"
		}
		fmt.Fprintf(w, "  %s: %s%s%s from %s on %s%s\n", profile, r.Kind, val, role, r.Effective, r.Subject, status)
	}
	for _, s := range e.Sources {
		v := ""
		if s.Verify {
			v = " [verify]"
		}
		fmt.Fprintf(w, "  source:     %s (%s, accessed %s)%s\n", s.Title, s.URL, s.Accessed, v)
	}
	fmt.Fprintf(w, "  review by:  %s\n", e.ReviewBy)
	return nil
}

func knowledgeStale(env *Env, kb *knowledge.KB, asJSON bool) error {
	now := time.Now()
	stale := kb.Stale(now)
	rules := kb.StaleRules(now)
	sort.Strings(stale)
	if asJSON {
		return writeJSON(env, map[string]any{"stale": stale, "stale_rules": rules})
	}
	fmt.Fprintf(env.Stdout, "%d stale entries, %d stale rules\n", len(stale), len(rules))
	for _, id := range stale {
		fmt.Fprintln(env.Stdout, " ", id)
	}
	for _, id := range rules {
		fmt.Fprintln(env.Stdout, " rule", id)
	}
	return nil
}

func knowledgeCheck(env *Env, dir string, failOnStale, asJSON bool) error {
	var fsys fs.FS = data.Knowledge()
	if dir != "" {
		fsys = os.DirFS(dir)
	}
	rep := knowledge.Check(fsys, knowledge.CheckOptions{Now: time.Now(), FailOnStale: failOnStale})
	if asJSON {
		if err := writeJSON(env, rep); err != nil {
			return err
		}
	} else {
		w := env.Stdout
		fmt.Fprintf(w, "files: %d  entities: %d  names: %d  oids: %d  bindings: %d  signals: %d  namespaces: %d  profiles: %s  rules: %d (%d unverified)\n",
			len(rep.Files), rep.Entities, rep.Names, rep.OIDs, rep.Bindings, rep.Signals, rep.Namespaces, strings.Join(rep.Profiles, ","), rep.Rules, rep.UnverifiedRules)
		fmt.Fprintf(w, "entities flagged verify (excluded from verdicts by default): %d\n", len(rep.Unverified))
		for _, s := range rep.Warnings {
			fmt.Fprintln(w, "warning:", s)
		}
		for _, s := range rep.Problems {
			fmt.Fprintln(w, "problem:", s)
		}
		if rep.OK() {
			fmt.Fprintln(w, "ok")
		}
	}
	if !rep.OK() {
		return &FindingsError{Msg: fmt.Sprintf("knowledge check found %d problem(s)", len(rep.Problems))}
	}
	return nil
}

func knowledgeLock(env *Env, dir string) error {
	if dir == "" {
		dir = filepath.Join("data", "knowledge")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return usageErrorf("lock needs the data directory on disk (looked for %s); pass --dir <path>", dir)
	}
	fsys := os.DirFS(dir)
	// Refuse to lock data that does not load: a lock file must pin reviewed, valid data.
	if _, err := knowledge.Load(fsys); err != nil {
		return fmt.Errorf("refusing to lock: the data does not validate: %w", err)
	}
	lock, err := knowledge.BuildLock(fsys)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, knowledge.LockFile)
	if err := os.WriteFile(path, lock.Encode(), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "locked %d files in %s\n", len(lock.Files), filepath.ToSlash(path))
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
