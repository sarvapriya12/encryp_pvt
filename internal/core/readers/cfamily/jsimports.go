package cfamily

import "encrypinv/internal/core/observe"

// ESImports records static and dynamic module imports. Type-only imports are
// omitted when runtimeOnly is true.
func ESImports(s *Source, runtimeOnly bool) map[int]bool {
	ts := s.Tokens
	skip := map[int]bool{}
	for i, t := range ts {
		if t.Text != "import" {
			continue
		}
		if i+2 < len(ts) && ts[i+1].Text == "(" && ts[i+2].Kind == 's' {
			s.Add(observe.KindImport, i, ts[i+2].Value, "", nil, s.Raw(i, i+2))
			skip[i] = true
			continue
		}
		if runtimeOnly && i+1 < len(ts) && ts[i+1].Text == "type" {
			continue
		}
		end := i + 1
		for end < len(ts) && ts[end].Text != ";" && ts[end].Kind != 's' {
			end++
		}
		if end >= len(ts) || ts[end].Kind != 's' {
			continue
		}
		module := ts[end].Value
		raw := s.Raw(i, end)
		if i+1 == end {
			s.Add(observe.KindImport, i, module, "", nil, raw)
			continue
		}
		if ts[i+1].Kind == 'i' && ts[i+1].Text != "from" && ts[i+1].Text != "type" {
			local := ts[i+1].Text
			s.Add(observe.KindImport, i+1, module, local, nil, raw)
			s.Aliases[local] = module
		}
		for j := i + 1; j < end; j++ {
			if ts[j].Text == "*" && j+2 < end && ts[j+1].Text == "as" && ts[j+2].Kind == 'i' {
				local := ts[j+2].Text
				s.Add(observe.KindImport, j, module, local, nil, raw)
				s.Aliases[local] = module
			}
			if ts[j].Text != "{" {
				continue
			}
			for k := j + 1; k < end && ts[k].Text != "}"; k++ {
				if ts[k].Kind != 'i' || ts[k].Text == "as" {
					continue
				}
				orig, local := ts[k].Text, ts[k].Text
				alias := ""
				if k+2 < end && ts[k+1].Text == "as" {
					local = ts[k+2].Text
					alias = local
					k += 2
				}
				sym := module + "." + orig
				s.Add(observe.KindImport, k, sym, alias, nil, raw)
				s.Aliases[local] = sym
			}
			break
		}
	}
	return skip
}

func RequireImports(s *Source, skip map[int]bool) {
	ts := s.Tokens
	for i, t := range ts {
		if t.Text != "require" || i+2 >= len(ts) || ts[i+1].Text != "(" || ts[i+2].Kind != 's' {
			continue
		}
		module := ts[i+2].Value
		skip[i] = true
		if i >= 2 && ts[i-1].Text == "=" && ts[i-2].Kind == 'i' {
			local := ts[i-2].Text
			s.Add(observe.KindImport, i, module, local, nil, s.Raw(i, i+2))
			s.Aliases[local] = module
			continue
		}
		if i >= 2 && ts[i-1].Text == "=" && ts[i-2].Text == "}" {
			open := i - 3
			for open >= 0 && ts[open].Text != "{" && ts[open].Text != ";" {
				open--
			}
			if open >= 0 && ts[open].Text == "{" {
				for j := open + 1; j < i-2; j++ {
					if ts[j].Kind != 'i' {
						continue
					}
					orig, local := ts[j].Text, ts[j].Text
					alias := ""
					if j+2 < i-2 && ts[j+1].Text == ":" {
						local = ts[j+2].Text
						alias = local
						j += 2
					}
					sym := module + "." + orig
					s.Add(observe.KindImport, j, sym, alias, nil, s.Raw(open, i+2))
					s.Aliases[local] = sym
				}
				continue
			}
		}
		s.Add(observe.KindImport, i, module, "", nil, s.Raw(i, i+2))
	}
}
