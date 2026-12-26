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
	"encrypinv/internal/core/readerdata"
	"encrypinv/internal/core/readers/shell"
)

type Reader struct {
	data readerdata.Data
}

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

// WithData returns a copy of the reader configured with knowledge-sourced rules.
func (r Reader) WithData(d readerdata.Data) observe.Reader {
	r.data = d
	return r
}

func trimValue(s string) string {
	s = strings.TrimSpace(strings.TrimSuffix(s, ";"))
	return strings.Trim(s, "\"'")
}
func fields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ':' && !strings.Contains(s, "://") })
}

func (r Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if strings.EqualFold(path.Ext(f.Path), ".json") && json.Valid(f.Content) {
		return readJSON(ctx, f)
	}
	if ext := strings.ToLower(path.Ext(f.Path)); (ext == ".yaml" || ext == ".yml") && !strings.EqualFold(path.Base(f.Path), ".encryp"+ext) {
		return r.readYAML(ctx, f)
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
			if kind := r.data.ListKind(key); kind != "" {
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
		cmds, err := shell.Reader{}.WithData(r.data).Read(ctx, f)
		if err != nil {
			return nil, err
		}
		out = append(out, cmds...)
	}
	observe.Sort(out)
	return out, nil
}

// readYAML shapes shared scalar and sequence records into observations. List
// names are selected by reader data; YAML syntax itself has no such policy.
func (r Reader) readYAML(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	parsed := lines.ReadYAML(observe.Sanitize(string(f.Content)))
	var out []observe.Observation
	for _, e := range parsed.Entries {
		o := f.New(observe.KindConfigKey, e.Line, e.Col)
		o.Symbol, o.Value, o.Raw = e.Key, e.Value, observe.ClipRaw(e.Raw)
		out = append(out, o)
		if !strings.Contains(e.Value, "://") {
			items := strings.FieldsFunc(e.Value, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ':' })
			if len(items) > 1 {
				call := f.New(observe.KindCall, e.Line, e.Col)
				call.Symbol, call.Raw = e.Key, o.Raw
				for _, item := range items {
					call.Args = append(call.Args, observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: strings.TrimSpace(item)})
				}
				out = append(out, call)
			}
		}
	}
	// A value the parser cannot represent is still passed on as written, so a
	// binding on that key reports it as unknown instead of dropping it.
	for _, e := range parsed.Unresolved {
		o := f.New(observe.KindConfigKey, e.Line, e.Col)
		o.Symbol, o.Value, o.Raw = e.Key, e.Value, observe.ClipRaw(e.Raw)
		out = append(out, o)
	}
	for _, item := range parsed.Items {
		if kind := r.data.ListKind(item.Parent); kind != "" {
			out = append(out, listItem(f, kind, item.Value, item.Line, item.Raw)...)
		}
	}
	// A flat inline sequence is still a useful list observation, even though
	// the scalar parser counts the flow construct as unsupported.
	for n, raw := range strings.Split(strings.ReplaceAll(string(f.Content), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		at := strings.Index(line, ": [")
		if at <= 0 || !strings.HasSuffix(line, "]") {
			continue
		}
		kind := r.data.ListKind(line[:at])
		if kind == "" {
			continue
		}
		for _, item := range strings.Split(line[at+3:len(line)-1], ",") {
			out = append(out, listItem(f, kind, item, n+1, raw)...)
		}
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
	o.Symbol = observe.ConfigListPrefix + kind
	o.Raw = observe.ClipRaw(raw)
	o.MaxConfidence = "low" // a list a template or a tool may or may not use
	o.Args = []observe.Arg{{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: item}}
	return []observe.Observation{o}
}
