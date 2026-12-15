package config

import (
	"context"
	"encoding/json"
	"path"
	"strings"
	"unicode"

	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/shell"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

func hasExt(p string, exts []string) bool {
	if len(exts) == 0 {
		return false
	}
	ext := path.Ext(p)
	for _, e := range exts {
		if ext == e {
			return true
		}
	}
	return false
}

func trimValue(s string) string {
	s = strings.TrimSpace(strings.TrimSuffix(s, ";"))
	return strings.Trim(s, "\"'")
}
func fields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ':' && !strings.Contains(s, "://") })
}

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if strings.EqualFold(path.Ext(f.Path), ".json") && json.Valid(f.Content) {
		return readJSON(ctx, f)
	}
	syn := lang.SyntaxFacts(f.Lang)
	li := lines.NewLineIndex(f.Content)
	var out []observe.Observation
	var sections []string
	list, listIndent := "", 0 // the YAML key whose algorithm list is being read
	for n := 1; n <= li.Count(); n++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw := observe.Sanitize(string(li.Text(n)))
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		// HCL blocks are structural declarations, not key/value lines. Emit
		// their type and labels so the knowledge layer can decide which ones
		// are security operations (for example Terraform resources).
		if hasExt(f.Path, syn.HCLBlockExts) {
			if blockType, labels, ok := hclBlockHeader(line); ok {
				col := strings.Index(raw, strings.TrimSpace(raw)) + 1
				o := f.New(observe.KindCall, n, col)
				o.Symbol = "hcl.block." + blockType
				if len(labels) > 0 {
					o.Symbol += "." + labels[0]
				}
				o.Raw = observe.ClipRaw(raw)
				for _, label := range labels {
					o.Args = append(o.Args, observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: label})
				}
				out = append(out, o)
				continue
			}
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if list != "" {
			if item, ok := strings.CutPrefix(line, "- "); ok && indent >= listIndent {
				out = append(out, listItem(f, list, item, n, raw)...)
				continue
			}
			list = ""
		}
		if strings.HasSuffix(line, "{") || line == "}" {
			continue
		}
		key, val := "", ""
		yaml := false
		if i := strings.Index(line, "="); i > 0 {
			key = strings.TrimSpace(line[:i])
			val = trimValue(line[i+1:])
		} else if i := strings.Index(line, ":"); i > 0 && !strings.Contains(line[:i], " ") {
			key = strings.TrimSpace(line[:i])
			val = trimValue(line[i+1:])
			yaml = true
		} else {
			p := strings.Fields(line)
			if len(p) >= 2 {
				key = p[0]
				val = trimValue(strings.TrimSpace(line[len(key):]))
			}
		}
		if key == "" {
			continue
		}
		if yaml {
			if kind := listKind(key); kind != "" {
				if val == "" {
					list, listIndent = kind, indent
				} else if inner, ok := strings.CutPrefix(val, "["); ok {
					for _, item := range strings.Split(strings.TrimSuffix(inner, "]"), ",") {
						out = append(out, listItem(f, kind, item, n, raw)...)
					}
				}
			}
			level := indent / 2
			if level < len(sections) {
				sections = sections[:level]
			}
			if val == "" {
				sections = append(sections, key)
				continue
			}
			if len(sections) > 0 {
				key = strings.Join(sections, ".") + "." + key
			}
		}
		col := strings.Index(raw, strings.TrimSpace(raw)) + 1
		o := f.New(observe.KindConfigKey, n, col)
		o.Symbol = key
		o.Value = val
		o.Raw = observe.ClipRaw(raw)
		out = append(out, o)
		// The observation schema permits args only on calls and PEM blocks.
		// Preserve list items on a companion call-shaped observation.
		if !strings.Contains(val, "://") {
			items := strings.FieldsFunc(val, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ':' })
			if len(items) > 1 {
				call := f.New(observe.KindCall, n, col)
				call.Symbol = key
				call.Raw = o.Raw
				for _, item := range items {
					call.Args = append(call.Args, observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: strings.TrimSpace(item)})
				}
				out = append(out, call)
			}
		}
	}
	if base := strings.ToLower(path.Base(f.Path)); base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") {
		cmds, err := shell.New().Read(ctx, f)
		if err != nil {
			return nil, err
		}
		out = append(out, cmds...)
	}
	observe.Sort(out)
	return out, nil
}

// hclBlockHeader accepts only complete single-line headers with quoted or
// bare labels. Expressions and malformed headers stay unresolved.
func hclBlockHeader(line string) (string, []string, bool) {
	if !strings.HasSuffix(strings.TrimSpace(line), "{") {
		return "", nil, false
	}
	parts := strings.Fields(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "{")))
	if len(parts) == 0 || !hclIdentifier(parts[0]) {
		return "", nil, false
	}
	labels := make([]string, 0, len(parts)-1)
	for _, p := range parts[1:] {
		p = strings.Trim(p, "\"")
		if !hclIdentifier(p) {
			return "", nil, false
		}
		labels = append(labels, p)
	}
	return parts[0], labels, true
}

func hclIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// ListPrefix marks the observation of one item of a list of algorithm names
// whose key says what the list is.
const ListPrefix = "list."

// listKind tells from a YAML key that its list holds algorithm names:
// ssh_ciphers_66_default, sshd_kex, tls_cipher_suites.
func listKind(key string) string {
	words := map[string]bool{}
	k := strings.ToLower(key)
	for _, w := range strings.FieldsFunc(k, func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		words[w] = true
	}
	ssh := words["ssh"] || words["sshd"]
	switch {
	case words["kex"] || words["kexalgorithms"]:
		return "ssh-kex"
	case ssh && (words["macs"] || words["mac"]):
		return "ssh-macs"
	case ssh && (words["ciphers"] || words["cipher"]):
		return "ssh-ciphers"
	case words["hostkeyalgorithms"] || ssh && words["host"] && words["key"] && words["algorithms"]:
		return "ssh-hostkeys"
	case words["ciphers"] || words["ciphersuites"] || words["cipher"] && words["suites"]:
		return "tls-ciphers"
	}
	return ""
}

func listItem(f observe.File, kind, item string, line int, raw string) []observe.Observation {
	item = trimValue(item)
	// templates, mappings and prose are not names
	if item == "" || strings.ContainsAny(item, "{}$ \t:=") {
		return nil
	}
	col := strings.Index(raw, item) + 1
	if col < 1 {
		col = 1
	}
	o := f.New(observe.KindCall, line, col)
	o.Symbol = ListPrefix + kind
	o.Raw = observe.ClipRaw(raw)
	o.MaxConfidence = "low" // a list a template or a tool may or may not use
	o.Args = []observe.Arg{{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: item}}
	return []observe.Observation{o}
}
