package cfamily

import (
	"sort"

	"encrypinv/internal/core/observe"
)

type objectVersion struct {
	at    int
	props []observe.Arg
}

func objectKey(function, name string) string { return function + "\x00" + name }

// TrackObjectValues records direct object literals and later writes in one
// pass. A write without a direct object literal invalidates earlier fields.
func (s *Source) TrackObjectValues() {
	s.objectValues = map[string][]objectVersion{}
	ts := s.Tokens
	for i := 0; i+2 < len(ts); i++ {
		if ts[i].Kind != 'i' {
			continue
		}
		write := false
		var props []observe.Arg
		switch {
		case ts[i+1].Text == "=" && ts[i+2].Text != "=" && ts[i+2].Text != ">":
			write = true
			if i > 0 && (ts[i-1].Text == "const" || ts[i-1].Text == "let" || ts[i-1].Text == "var") && ts[i+2].Text == "{" {
				if close := Match(ts, i+2, "{", "}"); close > i+2 {
					for _, a := range s.Arguments(ts[i+3 : close]) {
						if a.Name != "" {
							props = append(props, a)
						}
					}
				}
			}
		case i+3 < len(ts) && ts[i+1].Text == "." && ts[i+3].Text == "=":
			write = true
		case ts[i+1].Text == "[":
			if close := Match(ts, i+1, "[", "]"); close >= 0 && close+1 < len(ts) && ts[close+1].Text == "=" {
				write = true
			}
		}
		if write {
			key := objectKey(s.functions[i], ts[i].Text)
			s.objectValues[key] = append(s.objectValues[key], objectVersion{at: i, props: props})
		}
	}
}

func (s *Source) objectVariableProperties(name string, at int) []observe.Arg {
	versions := s.objectValues[objectKey(s.functions[at], name)]
	j := sort.Search(len(versions), func(j int) bool { return versions[j].at >= at })
	if j == 0 {
		return nil
	}
	return versions[j-1].props
}
