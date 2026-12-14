package cfamily

import "encrypinv/internal/core/observe"

// maxAssignValue bounds the tokens of one reported value; a longer one is
// reported as unread.
const maxAssignValue = 96

// Assignments reports every change of a plain variable: a declaration with a
// value, a plain or compound assignment. A value that is too long or not a
// plain "=" is opaque, so nothing downstream takes it for known. Names that
// Define already reported as constants are skipped.
func (s *Source) Assignments() {
	ts := s.Tokens
	constants := map[[2]int]bool{}
	for _, o := range s.Obs {
		if o.Kind == observe.KindConstant {
			constants[[2]int{o.Line, o.Col}] = true
		}
	}
	for i := 0; i+2 < len(ts); i++ {
		t := ts[i]
		if t.Kind != 'i' || (i > 0 && ts[i-1].Text == ".") || (i >= 2 && ts[i-2].Text == "-" && ts[i-1].Text == ">") || constants[[2]int{t.Line, t.Col}] {
			continue
		}
		start, compound := 0, false
		switch next := ts[i+1].Text; {
		case next == "=" && ts[i+2].Text != "=" && ts[i+2].Text != ">":
			start = i + 2
		case len(next) == 1 && isOperator(next[0]) && ts[i+2].Text == "=" && (i+3 >= len(ts) || ts[i+3].Text != "="):
			start, compound = i+3, true
		case len(next) == 2 && next[1] == '=' && isOperator(next[0]):
			start, compound = i+2, true
		default:
			continue
		}
		if start >= len(ts) {
			continue
		}
		how := ""
		if i > 0 && !compound {
			prev := ts[i-1]
			if prev.Kind == 'i' && prev.Text != "return" || prev.Text == "]" || prev.Text == ">" || prev.Text == "?" {
				how = observe.AssignDeclare
			}
		}
		end := start
		for depth := 0; end < len(ts) && end-start <= maxAssignValue; end++ {
			x := ts[end].Text
			if depth == 0 && (x == ";" || x == "," || x == ")" || x == "}" || x == "]") {
				break
			}
			if end > start && depth == 0 && ts[end].Line > ts[end-1].Line && x != "." && ts[end-1].Text != "." && ts[end-1].Text != "+" {
				break // a statement ended without a semicolon
			}
			switch x {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			}
		}
		arg := observe.Arg{Kind: observe.ArgUnknown, Value: "?"}
		if !compound && end > start && end-start <= maxAssignValue {
			arg = s.Argument(ts[start:end])
		}
		s.Add(observe.KindAssignment, i, t.Text, how, []observe.Arg{arg}, s.Raw(i, min(end, len(ts))-1))
	}
}

func isOperator(c byte) bool {
	switch c {
	case '+', '-', '*', '/', '%', '|', '&', '^':
		return true
	}
	return false
}
