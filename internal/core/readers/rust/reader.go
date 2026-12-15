package rust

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
	for i, t := range ts {
		if t.Text == "mod" && i+2 < len(ts) && ts[i+1].Kind == 'i' && ts[i+2].Text == ";" {
			s.Add(observe.KindImport, i, ts[i+1].Text, "mod", nil, s.Raw(i, i+2))
		}
		if t.Text == "use" {
			end := i + 1
			for end < len(ts) && ts[end].Text != ";" {
				end++
			}
			if end >= len(ts) {
				continue
			}
			brace := -1
			for j := i + 1; j < end; j++ {
				if ts[j].Text == "{" {
					brace = j
					break
				}
			}
			if brace >= 0 {
				prefix := strings.TrimSuffix(cfamily.Join(ts[i+1:brace]), "::")
				for j := brace + 1; j < end && ts[j].Text != "}"; j++ {
					if ts[j].Kind != 'i' || ts[j].Text == "as" {
						continue
					}
					orig, local := ts[j].Text, ts[j].Text
					alias := ""
					at := j
					if j+2 < end && ts[j+1].Text == "as" {
						local = ts[j+2].Text
						alias = local
						j += 2
					}
					sym := prefix + "::" + orig
					s.Add(observe.KindImport, at, sym, alias, nil, s.Raw(i, end))
					s.Aliases[local] = sym
				}
			} else {
				alias := ""
				stop := end
				for j := i + 1; j < end; j++ {
					if ts[j].Text == "as" && j+1 < end {
						alias = ts[j+1].Text
						stop = j
						break
					}
				}
				sym := cfamily.Join(ts[i+1 : stop])
				local := alias
				if local == "" {
					for j := stop - 1; j > i; j-- {
						if ts[j].Kind == 'i' {
							local = ts[j].Text
							break
						}
					}
				}
				s.Add(observe.KindImport, i, sym, alias, nil, s.Raw(i, end))
				if local != "" {
					s.Aliases[local] = sym
				}
			}
		}
		if t.Text == "const" || t.Text == "let" && i+1 < len(ts) && ts[i+1].Text != "mut" {
			nameAt := i + 1
			if nameAt < len(ts) && ts[nameAt].Kind == 'i' {
				eq := nameAt + 1
				for eq < len(ts) && ts[eq].Text != "=" && ts[eq].Text != ";" {
					eq++
				}
				if eq < len(ts) && ts[eq].Text == "=" {
					end := cfamily.ValueEnd(ts, eq+1)
					if !s.Define(ts[nameAt].Text, ts[eq+1:end], nameAt) {
						s.DefinePath(ts[nameAt].Text, ts[eq+1:end], nameAt)
					}
				}
			}
		}
		if t.Kind == 'i' && i+2 < len(ts) && ts[i+1].Text == ":" && i > 0 && (ts[i-1].Text == "{" || ts[i-1].Text == ",") {
			end := cfamily.ValueEnd(ts, i+2)
			if end > i+2 && ts[i+2].Kind != 'i' {
				s.Add(observe.KindConfigKey, i, t.Text, cfamily.Join(ts[i+2:end]), nil, s.Raw(i, end-1))
			}
		}
	}
	s.Definitions(cfamily.FirstIdent)
	s.Assignments()
	if err := s.Calls(ctx, nil); err != nil {
		return nil, err
	}
	return s.Finish(), nil
}
