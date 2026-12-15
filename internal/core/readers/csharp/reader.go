package csharp

import (
	"context"
	"strings"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/cfamily"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := cfamily.New(f, nil)
	ts := s.Tokens
	var object []bool
	inObject := false
	var classStack []string
	pendingClass := ""
	currentClass := func() string {
		var parts []string
		for _, c := range classStack {
			if c != "" {
				parts = append(parts, c)
			}
		}
		return strings.Join(parts, ".")
	}
	for i, t := range ts {
		if t.Kind == 'i' && (t.Text == "class" || t.Text == "struct" || t.Text == "interface" || t.Text == "record" || t.Text == "namespace") &&
			(i == 0 || ts[i-1].Text != ".") && i+1 < len(ts) && ts[i+1].Kind == 'i' {
			cls := ts[i+1].Text
			if t.Text == "namespace" {
				for k := i + 2; k+1 < len(ts) && ts[k].Text == "." && ts[k+1].Kind == 'i'; k += 2 {
					cls += "." + ts[k+1].Text
				}
			}
			pendingClass = cls
		}
		if t.Text == ";" {
			pendingClass = ""
		}
		if t.Text == "{" {
			isNew := false
			for k := i - 1; k >= 0 && k >= i-8 && ts[k].Text != ";" && ts[k].Text != "{"; k-- {
				if ts[k].Text == "new" {
					isNew = true
					break
				}
			}
			object = append(object, inObject)
			if isNew {
				inObject = true
			}
			classStack = append(classStack, pendingClass)
			pendingClass = ""
		}
		if t.Text == "}" && len(object) > 0 {
			inObject = object[len(object)-1]
			object = object[:len(object)-1]
		}
		if t.Text == "}" && len(classStack) > 0 {
			classStack = classStack[:len(classStack)-1]
		}
		if t.Text == "using" && i+1 < len(ts) {
			end := i + 1
			for end < len(ts) && ts[end].Text != ";" {
				end++
			}
			if end < len(ts) && end > i+1 {
				alias := ""
				start := i + 1
				if i+2 < end && ts[i+2].Text == "=" {
					alias = ts[i+1].Text
					start = i + 3
				}
				sym := cfamily.Join(ts[start:end])
				s.Add(observe.KindImport, i, sym, alias, nil, s.Raw(i, end))
				if alias != "" {
					s.Aliases[alias] = sym
				}
			}
		}
		if t.Text == "const" {
			end := i + 1
			for end < len(ts) && ts[end].Text != "=" && ts[end].Text != ";" {
				end++
			}
			if end < len(ts) && ts[end].Text == "=" && end > i+1 {
				nameAt := end - 1
				for nameAt > i && ts[nameAt].Kind != 'i' {
					nameAt--
				}
				vEnd := cfamily.ValueEnd(ts, end+1)
				if nameAt > i {
					s.DefineClass(currentClass(), ts[nameAt].Text, ts[end+1:vEnd], nameAt)
				}
			}
		}
		if t.Text == "new" && i+1 < len(ts) && ts[i+1].Kind == 'i' {
			end := i + 2
			for end+1 < len(ts) && ts[end].Text == "." && ts[end+1].Kind == 'i' {
				end += 2
			}
			if end < len(ts) && ts[end].Text == "{" {
				sym := s.Qualified(cfamily.Join(ts[i+1 : end]))
				s.Add(observe.KindCall, i+1, sym, "", nil, s.Raw(i, end))
			}
		}
		if t.Kind == 'i' && i+2 < len(ts) && ts[i+1].Text == "=" {
			property := inObject || i > 0 && ts[i-1].Text == "."
			if property {
				end := cfamily.ValueEnd(ts, i+2)
				name := t.Text
				if i > 1 && ts[i-1].Text == "." && ts[i-2].Kind == 'i' {
					name = ts[i-2].Text + "." + name
				}
				v := strings.TrimSpace(cfamily.Join(ts[i+2 : end]))
				if a := s.Argument(ts[i+2 : end]); a.Resolved != "" {
					v = a.Resolved
				}
				if v != "" {
					last := end - 1
					if last < i+2 {
						last = i + 2
					}
					s.Add(observe.KindConfigKey, i, name, v, nil, s.Raw(i, last))
				}
			}
		}
	}
	s.Definitions(cfamily.LastIdent)
	s.Assignments()
	if err := s.Calls(ctx, nil); err != nil {
		return nil, err
	}
	return s.Finish(), nil
}
