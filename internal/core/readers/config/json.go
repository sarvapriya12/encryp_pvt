package config

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
)

const maxJSONDepth = 64

// readJSON reports every scalar of a valid JSON document as a config key with
// its dotted path. An array of scalars is one value; like the line reader it
// also reports a companion call that carries the items.
func readJSON(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	src, _ := lines.StripBOM(f.Content)
	base := len(f.Content) - len(src)
	li := lines.NewLineIndex(f.Content)
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	var out []observe.Observation
	emit := func(key string, items []string, off int) {
		if key == "" || len(items) == 0 {
			return
		}
		line, col := li.Position(base + off)
		o := f.New(observe.KindConfigKey, line, col)
		o.Symbol = observe.Sanitize(key)
		o.Value = observe.Sanitize(strings.Join(items, " "))
		o.Raw = observe.ClipRaw(string(li.Text(line)))
		out = append(out, o)
		var parts []string
		for _, it := range items {
			if strings.Contains(it, "://") {
				return
			}
			parts = append(parts, strings.FieldsFunc(it, func(r rune) bool { return r == ' ' || r == ',' || r == ':' })...)
		}
		if len(parts) > 1 {
			c := f.New(observe.KindCall, line, col)
			c.Symbol, c.Raw = o.Symbol, o.Raw
			for _, p := range parts {
				c.Args = append(c.Args, observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: observe.Sanitize(p)})
			}
			out = append(out, c)
		}
	}
	var value func(key string, depth int) (scalar string, isScalar bool)
	value = func(key string, depth int) (string, bool) {
		tok, err := dec.Token()
		if err != nil || depth > maxJSONDepth || ctx.Err() != nil {
			return "", false
		}
		switch v := tok.(type) {
		case string:
			return v, true
		case json.Number:
			return v.String(), true
		case bool:
			if v {
				return "true", true
			}
			return "false", true
		case json.Delim:
			var items []string
			first := 0
			for dec.More() {
				child := key
				if v == '{' {
					k, err := dec.Token()
					if err != nil {
						return "", false
					}
					name, _ := k.(string)
					if child != "" {
						child += "."
					}
					child += name
				}
				s, ok := value(child, depth+1)
				off := int(dec.InputOffset()) - 1
				if ok && v == '{' {
					emit(child, []string{s}, off)
				} else if ok {
					if len(items) == 0 {
						first = off
					}
					items = append(items, s)
				}
			}
			if _, err := dec.Token(); err != nil {
				return "", false
			}
			emit(key, items, first)
		}
		return "", false
	}
	value("", 0)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	observe.Sort(out)
	return out, nil
}
