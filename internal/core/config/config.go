// Package config reads and validates the user's declarations in .encryp.yml:
// wrappers of crypto APIs, extra library bindings, paths to leave out and the
// policy profile to judge with. The file is strict on purpose: an unknown key,
// a wrong type or a value the knowledge base does not know is an error with
// the line number, never silently ignored, because a declaration that is
// half applied gives a report the user cannot trust. A malformed file is a
// usage error (exit code 2).
//
// # The file
//
//	version: 1                     # optional; the only version is 1
//	policy: nist                   # optional policy profile id
//	ignore:                        # optional: paths not scanned (.gitignore syntax)
//	  - docs/**
//	  - "**/*.generated.py"
//	wrappers:                      # optional: calls that pass arguments to a known API
//	  - call: acme.crypto.digest   # the callee as written or qualified
//	    language: python
//	    sink: hashlib.new          # a symbol the knowledge base binds
//	    args: [0, 1]               # sink argument k is taken from call argument args[k]; -1 leaves it out
//	bindings:                      # optional: extra library bindings
//	  - id: acme-seal              # reported as rule "user.acme-seal"
//	    language: python
//	    symbol: acme.crypto.seal
//	    library: acme              # optional; default: the first part of the symbol
//	    role: encrypt
//	    entity: AES-256-GCM        # a fixed algorithm, or entity_from for a name argument:
//	    # entity_from:
//	    #   arg: 0
//	    #   parse: name
//	    # params:
//	    #   - arg: 1
//	    #     as: key-bits
//
// The reader accepts the small YAML subset described in yaml.go and nothing
// else.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/resolve"
	"encrypinv/internal/utils"
)

const maxConfigBytes = 1 << 20

// FileName is the name of the config file looked up at the scan root.
const FileName = ".encryp.yml"

// Problem is one thing wrong with the file, with its line.
type Problem struct {
	File string
	Line int
	Msg  string
}

func (p Problem) String() string {
	switch {
	case p.File != "" && p.Line > 0:
		return fmt.Sprintf("%s:%d: %s", p.File, p.Line, p.Msg)
	case p.File != "":
		return fmt.Sprintf("%s: %s", p.File, p.Msg)
	}
	return p.Msg
}

// Error is a malformed or invalid config file. It lists every problem found
// (up to a limit); the CLI maps it to exit code 2.
type Error struct {
	Problems []Problem
}

func (e *Error) Error() string {
	var lines []string
	for _, p := range e.Problems {
		lines = append(lines, p.String())
	}
	return strings.Join(lines, "\n")
}

// Wrapper is a declared wrapper.
type Wrapper struct {
	Line     int
	Call     string
	Language string
	Sink     string
	Args     []int
}

// Binding is a declared extra binding.
type Binding struct {
	Line       int
	ID         string
	Language   string
	Library    string
	Symbol     string
	Role       string
	Entity     string
	EntityFrom *knowledge.ArgRef
	Params     []knowledge.ParamRule
}

// Config is a parsed .encryp.yml.
type Config struct {
	// Source is the file name used in messages.
	Source string
	// Version is the declared version (1 when the file does not say).
	Version  int
	Policy   string
	PolicyAt int
	Ignore   []string
	Wrappers []Wrapper
	Bindings []Binding
}

var topKeys = []string{"version", "policy", "ignore", "wrappers", "bindings"}

const maxProblems = 20

type collector struct {
	file string
	ps   []Problem
}

func (c *collector) add(line int, format string, a ...any) {
	if len(c.ps) < maxProblems {
		c.ps = append(c.ps, Problem{File: c.file, Line: line, Msg: fmt.Sprintf(format, a...)})
	}
}

// Parse reads and structurally validates a config file: syntax, keys, types.
// It does not need the knowledge base; Validate checks the values against it.
func Parse(name string, data []byte) (*Config, error) {
	root, err := parseYAML(name, data)
	if err != nil {
		return nil, err
	}
	c := &collector{file: name}
	cfg := &Config{Source: name, Version: 1}
	if root.kind != nMap {
		c.add(root.line, "the file must be a mapping of settings (version, policy, ignore, wrappers, bindings)")
		return nil, &Error{Problems: c.ps}
	}
	checkKeys(c, root, topKeys, "")
	if v, line, ok := root.get("version"); ok {
		if n, ok := asInt(c, v, "version"); ok {
			if n != 1 {
				c.add(line, "unsupported version %d: this release reads version 1", n)
			}
			cfg.Version = n
		}
	}
	if v, line, ok := root.get("policy"); ok {
		if s, ok := asString(c, v, "policy"); ok {
			cfg.Policy, cfg.PolicyAt = s, line
		}
	}
	if v, _, ok := root.get("ignore"); ok {
		cfg.Ignore = asStringList(c, v, "ignore")
		for _, p := range cfg.Ignore {
			if strings.TrimSpace(p) == "" || strings.ContainsRune(p, 0) {
				c.add(v.line, "ignore: a pattern must be a non-empty path pattern")
			}
		}
	}
	if v, _, ok := root.get("wrappers"); ok {
		cfg.Wrappers = parseWrappers(c, v)
	}
	if v, _, ok := root.get("bindings"); ok {
		cfg.Bindings = parseBindings(c, v)
	}
	if len(c.ps) > 0 {
		return nil, &Error{Problems: c.ps}
	}
	return cfg, nil
}

func checkKeys(c *collector, n *node, allowed []string, where string) {
	for i, k := range n.keys {
		ok := false
		for _, a := range allowed {
			if a == k {
				ok = true
			}
		}
		if !ok {
			ctx := ""
			if where != "" {
				ctx = " in " + where
			}
			c.add(n.keyLines[i], "unknown key %q%s (valid: %s)", k, ctx, strings.Join(allowed, ", "))
		}
	}
}

func asString(c *collector, n *node, what string) (string, bool) {
	if n.kind != nScalar || n.null {
		c.add(n.line, "%s must be a single value", what)
		return "", false
	}
	return n.text, true
}

func asInt(c *collector, n *node, what string) (int, bool) {
	s, ok := asString(c, n, what)
	if !ok {
		return 0, false
	}
	v, err := strconv.Atoi(s)
	if err != nil || n.quoted {
		c.add(n.line, "%s must be an integer", what)
		return 0, false
	}
	return v, true
}

func asStringList(c *collector, n *node, what string) []string {
	if n.kind != nSeq {
		c.add(n.line, "%s must be a list", what)
		return nil
	}
	var out []string
	for _, it := range n.items {
		if s, ok := asString(c, it, what+" item"); ok {
			out = append(out, s)
		}
	}
	return out
}

func asIntList(c *collector, n *node, what string) []int {
	if n.kind != nSeq {
		c.add(n.line, "%s must be a list of integers, for example [0, 1]", what)
		return nil
	}
	var out []int
	for _, it := range n.items {
		if v, ok := asInt(c, it, what+" item"); ok {
			out = append(out, v)
		}
	}
	return out
}

func requiredString(c *collector, m *node, key, where string) (string, int) {
	v, line, ok := m.get(key)
	if !ok {
		c.add(m.line, "%s needs %q", where, key)
		return "", m.line
	}
	s, ok := asString(c, v, where+" "+key)
	if ok && strings.TrimSpace(s) == "" {
		c.add(line, "%s %s must not be empty", where, key)
	}
	return s, line
}

func parseWrappers(c *collector, n *node) []Wrapper {
	if n.kind != nSeq {
		c.add(n.line, "wrappers must be a list")
		return nil
	}
	var out []Wrapper
	for _, it := range n.items {
		if it.kind != nMap {
			c.add(it.line, "a wrapper must be a mapping with call, language, sink and args")
			continue
		}
		checkKeys(c, it, []string{"call", "language", "sink", "args"}, "a wrapper")
		w := Wrapper{Line: it.line}
		w.Call, _ = requiredString(c, it, "call", "wrapper")
		w.Language, _ = requiredString(c, it, "language", "wrapper")
		w.Sink, _ = requiredString(c, it, "sink", "wrapper")
		if v, line, ok := it.get("args"); !ok {
			c.add(it.line, "wrapper needs \"args\", for example [0]")
		} else {
			w.Args = asIntList(c, v, "wrapper args")
			if len(w.Args) == 0 {
				c.add(line, "wrapper args must list at least one argument position")
			}
			for _, a := range w.Args {
				if a < -1 {
					c.add(line, "wrapper args: %d is not an argument position (use -1 to leave a sink argument out)", a)
				}
			}
		}
		out = append(out, w)
	}
	return out
}

func parseBindings(c *collector, n *node) []Binding {
	if n.kind != nSeq {
		c.add(n.line, "bindings must be a list")
		return nil
	}
	var out []Binding
	for _, it := range n.items {
		if it.kind != nMap {
			c.add(it.line, "a binding must be a mapping with id, language, symbol, role and entity or entity_from")
			continue
		}
		checkKeys(c, it, []string{"id", "language", "library", "symbol", "role", "entity", "entity_from", "params"}, "a binding")
		b := Binding{Line: it.line}
		b.ID, _ = requiredString(c, it, "id", "binding")
		b.Language, _ = requiredString(c, it, "language", "binding")
		b.Symbol, _ = requiredString(c, it, "symbol", "binding")
		b.Role, _ = requiredString(c, it, "role", "binding")
		if v, _, ok := it.get("library"); ok {
			b.Library, _ = asString(c, v, "binding library")
		}
		if v, _, ok := it.get("entity"); ok {
			b.Entity, _ = asString(c, v, "binding entity")
		}
		if v, line, ok := it.get("entity_from"); ok {
			if v.kind != nMap {
				c.add(line, "entity_from must be a mapping with arg and parse")
			} else {
				checkKeys(c, v, []string{"arg", "name", "parse"}, "entity_from")
				ref := &knowledge.ArgRef{Arg: 0, Parse: "name"}
				if a, _, ok := v.get("arg"); ok {
					ref.Arg, _ = asInt(c, a, "entity_from arg")
				} else if _, _, hasName := v.get("name"); !hasName {
					c.add(line, "entity_from needs \"arg\" (or a keyword \"name\")")
				}
				if a, _, ok := v.get("name"); ok {
					ref.Name, _ = asString(c, a, "entity_from name")
					if _, _, hasArg := v.get("arg"); !hasArg {
						ref.Arg = -1
					}
				}
				if a, _, ok := v.get("parse"); ok {
					ref.Parse, _ = asString(c, a, "entity_from parse")
				}
				b.EntityFrom = ref
			}
		}
		if v, line, ok := it.get("params"); ok {
			if v.kind != nSeq {
				c.add(line, "params must be a list")
			} else {
				for _, p := range v.items {
					if p.kind != nMap {
						c.add(p.line, "a param must be a mapping with arg and as")
						continue
					}
					checkKeys(c, p, []string{"arg", "name", "as", "parse"}, "a param")
					pr := knowledge.ParamRule{Arg: -1}
					if a, _, ok := p.get("arg"); ok {
						pr.Arg, _ = asInt(c, a, "param arg")
					}
					if a, _, ok := p.get("name"); ok {
						pr.Name, _ = asString(c, a, "param name")
					}
					if _, _, hasArg := p.get("arg"); !hasArg && pr.Name == "" {
						c.add(p.line, "a param needs \"arg\" (or a keyword \"name\")")
					}
					pr.As, _ = requiredString(c, p, "as", "param")
					if a, _, ok := p.get("parse"); ok {
						pr.Parse, _ = asString(c, a, "param parse")
					}
					b.Params = append(b.Params, pr)
				}
			}
		}
		if b.Entity == "" && b.EntityFrom == nil {
			c.add(it.line, "binding %q needs entity or entity_from", b.ID)
		}
		if b.Entity != "" && b.EntityFrom != nil {
			c.add(it.line, "binding %q: set entity or entity_from, not both", b.ID)
		}
		out = append(out, b)
	}
	return out
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Validate checks the declarations against the knowledge base: the policy
// profile exists, binding entities, roles, parse formats and parameter kinds
// are known, wrapper sinks are bound symbols. It returns an *Error listing
// every problem with its line.
func (cfg *Config) Validate(kb *knowledge.KB) error {
	c := &collector{file: cfg.Source}
	if cfg.Policy != "" {
		if _, ok := kb.Profile(cfg.Policy); !ok {
			c.add(cfg.PolicyAt, "unknown policy %q (known: %s)", cfg.Policy, strings.Join(kb.Profiles(), ", "))
		}
	}
	userSymbols := map[string]bool{}
	seenID := map[string]int{}
	for _, b := range cfg.Bindings {
		if prev, dup := seenID[b.ID]; dup {
			c.add(b.Line, "binding id %q is already used at line %d", b.ID, prev)
		}
		seenID[b.ID] = b.Line
		if !idPattern.MatchString(b.ID) {
			c.add(b.Line, "binding id %q must be letters, digits, '.', '_' or '-'", b.ID)
		}
		if !knowledge.Languages[b.Language] {
			c.add(b.Line, "binding %q: unknown language %q (known: %s)", b.ID, b.Language, strings.Join(sortedKeys(knowledge.Languages), ", "))
		}
		if !knowledge.Roles[b.Role] {
			c.add(b.Line, "binding %q: unknown role %q (known: %s)", b.ID, b.Role, strings.Join(sortedKeys(knowledge.Roles), ", "))
		}
		if b.Entity != "" {
			if _, ok := kb.Entity(b.Entity); !ok {
				c.add(b.Line, "binding %q: unknown entity %q (see: encryp-inv knowledge list)", b.ID, b.Entity)
			}
		}
		if b.EntityFrom != nil && !knowledge.ParseFormats[b.EntityFrom.Parse] {
			c.add(b.Line, "binding %q: unknown entity_from parse %q (known: %s)", b.ID, b.EntityFrom.Parse, strings.Join(sortedKeys(knowledge.ParseFormats), ", "))
		}
		for _, p := range b.Params {
			if !knowledge.ParamKinds[p.As] {
				c.add(b.Line, "binding %q: unknown param kind %q (known: %s)", b.ID, p.As, strings.Join(sortedKeys(knowledge.ParamKinds), ", "))
			}
			if p.Parse != "" && !knowledge.ParseFormats[p.Parse] {
				c.add(b.Line, "binding %q: unknown param parse %q", b.ID, p.Parse)
			}
		}
		if len(kb.BindingsFor(b.Language, "", b.Symbol)) > 0 {
			c.add(b.Line, "binding %q: the knowledge base already binds %s %s; declare a wrapper instead, or pick another symbol", b.ID, b.Language, b.Symbol)
		}
		userSymbols[b.Language+"\x00"+b.Symbol] = true
	}
	for _, w := range cfg.Wrappers {
		if !knowledge.Languages[w.Language] {
			c.add(w.Line, "wrapper %q: unknown language %q", w.Call, w.Language)
			continue
		}
		if len(kb.BindingsFor(w.Language, "", w.Sink)) == 0 && !userSymbols[w.Language+"\x00"+w.Sink] {
			c.add(w.Line, "wrapper %q: sink %q is not a symbol the knowledge base binds for %s", w.Call, w.Sink, w.Language)
		}
	}
	if len(c.ps) > 0 {
		return &Error{Problems: c.ps}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// KnowledgeBindings returns the declared bindings in the form of the
// knowledge base, with the rule id "user.<id>".
func (cfg *Config) KnowledgeBindings() []knowledge.Binding {
	var out []knowledge.Binding
	for _, b := range cfg.Bindings {
		lib := b.Library
		if lib == "" {
			lib = strings.SplitN(b.Symbol, ".", 2)[0]
		}
		out = append(out, knowledge.Binding{
			ID: "user." + b.ID, Language: b.Language, Library: lib, Symbol: b.Symbol, Role: b.Role,
			Entity: b.Entity, EntityFrom: b.EntityFrom, Params: b.Params,
			Notes: "declared in " + cfg.Source,
		})
	}
	return out
}

// DeclaredWrappers returns the declared wrappers for the resolver.
func (cfg *Config) DeclaredWrappers() []resolve.DeclaredWrapper {
	var out []resolve.DeclaredWrapper
	for _, w := range cfg.Wrappers {
		out = append(out, resolve.DeclaredWrapper{
			Lang: w.Language, Call: w.Call, Sink: w.Sink, Args: w.Args,
			Source: fmt.Sprintf("%s:%d", cfg.Source, w.Line),
		})
	}
	return out
}

// Load reads path (capped at 1 MiB) and parses it. Pass the knowledge base to
// also validate the values (it may be nil to check the syntax only).
func Load(path string, kb *knowledge.KB) (*Config, error) {
	data, tooLarge, err := utils.ReadCapped(path, maxConfigBytes)
	if err != nil {
		return nil, err
	}
	if tooLarge {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), maxConfigBytes)
	}
	cfg, err := Parse(filepath.Base(path), data)
	if err != nil {
		return nil, err
	}
	if kb != nil {
		if err := cfg.Validate(kb); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// Find returns the path of the config file in dir, and whether it exists.
func Find(dir string) (string, bool) {
	p := filepath.Join(dir, FileName)
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return "", false
	}
	return p, true
}
