package score

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// ReportSchema names the JSON report format.
const ReportSchema = "encryp-inv/score/v0"

// Group is precision, recall and F1 for one slice of the corpus. A metric
// whose denominator is zero is null (undefined), never 0 or 1.
type Group struct {
	Name      string   `json:"name"`
	TP        int      `json:"tp"`
	FP        int      `json:"fp"`
	FN        int      `json:"fn"`
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
	F1        *float64 `json:"f1"`
}

// Macro averages a metric over groups where it is defined.
type Macro struct {
	Groups    int      `json:"groups"`
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
	F1        *float64 `json:"f1"`
}

// Field is accuracy of one field among matched findings, counting only the
// matched cases whose label states that field.
type Field struct {
	Name     string   `json:"name"`
	Total    int      `json:"total"`
	Correct  int      `json:"correct"`
	Accuracy *float64 `json:"accuracy"`
}

// FlagStats is flag-level agreement among matched findings.
type FlagStats struct {
	Expected  int      `json:"expected"`
	Reported  int      `json:"reported"`
	Agreed    int      `json:"agreed"`
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
}

// TNStats covers the precision traps.
type TNStats struct {
	Cases                int      `json:"cases"`
	CasesHit             int      `json:"cases_hit"`
	FalsePositives       int      `json:"false_positives"`
	FalsePositiveRate    *float64 `json:"false_positive_rate"`
	FalsePositiveRateDef string   `json:"false_positive_rate_definition"`
}

// UnknownStats covers cases whose right answer is "unknown".
type UnknownStats struct {
	Cases                 int      `json:"cases"`
	Abstained             int      `json:"abstained"`
	Ambiguous             int      `json:"ambiguous"`
	Guessed               int      `json:"guessed"`
	Missed                int      `json:"missed"`
	CorrectAbstentionRate *float64 `json:"correct_abstention_rate"`
}

// CoverageStats separates "did it answer" from "was the answer right".
type CoverageStats struct {
	AnswerableCases  int      `json:"answerable_cases"`
	ResolvedAnswers  int      `json:"resolved_answers"`
	Coverage         *float64 `json:"coverage"`
	RecallOnResolved *float64 `json:"recall_on_resolved"`
}

// Outcomes counts the answerable cases by outcome.
type Outcomes struct {
	Matched   int `json:"matched"`
	Ambiguous int `json:"ambiguous"`
	Abstained int `json:"abstained"`
	Wrong     int `json:"wrong"`
	Missed    int `json:"missed"`
}

// FindingsSummary counts what was read.
type FindingsSummary struct {
	Total           int `json:"total"`
	Scored          int `json:"scored"`
	IgnoredMetadata int `json:"ignored_corpus_metadata"`
	IgnoredOutside  int `json:"ignored_outside_corpus"`
	Resolved        int `json:"resolved"`
	Ambiguous       int `json:"ambiguous"`
	Unknown         int `json:"unknown"`
}

// TruthSummary counts the labels.
type TruthSummary struct {
	Cases     int      `json:"cases"`
	TP        int      `json:"tp"`
	TN        int      `json:"tn"`
	UNK       int      `json:"unk"`
	Languages []string `json:"languages"`
}

// Miss is an answerable case that was not matched.
type Miss struct {
	ID        string `json:"id"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Category  string `json:"category"`
	Algorithm string `json:"expected_algorithm,omitempty"`
	Outcome   string `json:"outcome"`
}

// FalsePositive is a finding that matched no label.
type FalsePositive struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Rule      string `json:"rule"`
	Algorithm string `json:"algorithm,omitempty"`
	Status    string `json:"status"`
	Reason    string `json:"reason"`
	Case      string `json:"case,omitempty"`
	Category  string `json:"category"`
}

// Interval is a 95 percent percentile bootstrap interval.
type Interval struct {
	Low  *float64 `json:"low"`
	High *float64 `json:"high"`
}

// BootstrapStats are bootstrap intervals for the micro metrics.
type BootstrapStats struct {
	Resamples int      `json:"resamples"`
	Seed      int64    `json:"seed"`
	Precision Interval `json:"precision"`
	Recall    Interval `json:"recall"`
	F1        Interval `json:"f1"`
}

// Report is the full result of one scoring run. It holds no timestamps and no
// absolute paths, so equal inputs give byte-equal output.
type Report struct {
	Schema        string          `json:"schema"`
	Mode          string          `json:"mode"`
	LineTolerance int             `json:"line_tolerance"`
	Headline      bool            `json:"headline"`
	Truth         TruthSummary    `json:"truth"`
	Findings      FindingsSummary `json:"findings"`
	Overall       Group           `json:"overall"`
	MacroLanguage Macro           `json:"macro_by_language"`
	MacroCategory Macro           `json:"macro_by_category"`
	ByLanguage    []Group         `json:"by_language"`
	ByCategory    []Group         `json:"by_category"`
	ByPrimitive   []Group         `json:"by_primitive"`
	FieldAccuracy []Field         `json:"field_accuracy"`
	Flags         FlagStats       `json:"flag_agreement"`
	Outcomes      Outcomes        `json:"outcomes"`
	Coverage      CoverageStats   `json:"coverage"`
	TN            TNStats         `json:"true_negatives"`
	Unknown       UnknownStats    `json:"unknown_cases"`
	Missed        []Miss          `json:"missed"`
	FalsePos      []FalsePositive `json:"false_positives"`
	Bootstrap     *BootstrapStats `json:"bootstrap,omitempty"`
}

type tally struct{ tp, fp, fn int }

type groups map[string]*tally

func (g groups) get(k string) *tally {
	t := g[k]
	if t == nil {
		t = &tally{}
		g[k] = t
	}
	return t
}

func (g groups) list() []Group {
	names := make([]string, 0, len(g))
	for k := range g {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]Group, 0, len(names))
	for _, k := range names {
		t := g[k]
		out = append(out, Group{
			Name: k, TP: t.tp, FP: t.fp, FN: t.fn,
			Precision: ratio(t.tp, t.tp+t.fp), Recall: ratio(t.tp, t.tp+t.fn), F1: f1(t.tp, t.fp, t.fn),
		})
	}
	return out
}

func macro(gs []Group) Macro {
	var m Macro
	mean := func(get func(Group) *float64) *float64 {
		sum, n := 0.0, 0
		for _, g := range gs {
			if v := get(g); v != nil {
				sum += *v
				n++
			}
		}
		if n == 0 {
			return nil
		}
		return round6(sum / float64(n))
	}
	m.Groups = len(gs)
	m.Precision = mean(func(g Group) *float64 { return g.Precision })
	m.Recall = mean(func(g Group) *float64 { return g.Recall })
	m.F1 = mean(func(g Group) *float64 { return g.F1 })
	return m
}

func primitiveOf(c Case) string {
	if c.Expected.Primitive == "" {
		return noPrimitiveGroup
	}
	return c.Expected.Primitive
}

func buildReport(rep *Report, t *Truth, cases []caseState, fsts []findingState, fields map[string]*fieldTally, fl FlagStats) {
	rep.Mode = "strict"
	rep.Headline = true
	if rep.LineTolerance != 0 {
		rep.Mode = fmt.Sprintf("lenient (line tolerance %d)", rep.LineTolerance)
		rep.Headline = false
	}
	rep.Truth.Languages = t.Languages
	byLang, byCat, byPrim := groups{}, groups{}, groups{}
	var overall tally
	rep.Missed = []Miss{}
	rep.FalsePos = []FalsePositive{}

	for i := range cases {
		cs := &cases[i]
		c := cs.c
		rep.Truth.Cases++
		switch c.Label {
		case LabelTP:
			rep.Truth.TP++
		case LabelTN:
			rep.Truth.TN++
		default:
			rep.Truth.UNK++
		}
		l, ca, p := byLang.get(c.Language), byCat.get(c.Category), byPrim.get(primitiveOf(c))
		switch {
		case c.answerable():
			rep.Coverage.AnswerableCases++
			if cs.answered {
				rep.Coverage.ResolvedAnswers++
			}
			if cs.outcome == OutMatched {
				for _, x := range []*tally{l, ca, p, &overall} {
					x.tp++
				}
			} else {
				for _, x := range []*tally{l, ca, p, &overall} {
					x.fn++
				}
				rep.Missed = append(rep.Missed, Miss{
					ID: c.ID, File: c.Path, Line: c.Line, Category: c.Category,
					Algorithm: c.Expected.Algorithm, Outcome: cs.outcome,
				})
			}
			switch cs.outcome {
			case OutMatched:
				rep.Outcomes.Matched++
			case OutAmbiguous:
				rep.Outcomes.Ambiguous++
			case OutAbstained:
				rep.Outcomes.Abstained++
			case OutWrong:
				rep.Outcomes.Wrong++
			default:
				rep.Outcomes.Missed++
			}
		case c.abstain():
			rep.Unknown.Cases++
			switch cs.outcome {
			case UnkAbstained:
				rep.Unknown.Abstained++
			case UnkAmbiguous:
				rep.Unknown.Ambiguous++
			case UnkGuessed:
				rep.Unknown.Guessed++
			default:
				rep.Unknown.Missed++
			}
		case c.Label == LabelTN:
			rep.TN.Cases++
			if cs.fps > 0 {
				rep.TN.CasesHit++
				rep.TN.FalsePositives += cs.fps
			}
		}
	}
	for i := range fsts {
		fs := &fsts[i]
		if fs.ignored || fs.fpReason == "" {
			continue
		}
		fp := FalsePositive{
			File: fs.f.File, Line: fs.f.Line, Rule: fs.f.Rule, Algorithm: fs.f.Algorithm,
			Status: fs.f.Status, Reason: fs.fpReason, Category: unlabelledGroup,
		}
		lang, cat, prim := unknownLangGroup, unlabelledGroup, unlabelledGroup
		if first, _, ok := strings.Cut(fs.f.File, "/"); ok {
			lang = first
		}
		if fs.fpCase >= 0 {
			c := cases[fs.fpCase].c
			lang, cat, prim = c.Language, c.Category, primitiveOf(c)
			fp.Case, fp.Category = c.ID, c.Category
		}
		byLang.get(lang).fp++
		byCat.get(cat).fp++
		byPrim.get(prim).fp++
		overall.fp++
		rep.FalsePos = append(rep.FalsePos, fp)
	}

	rep.Overall = Group{
		Name: "overall", TP: overall.tp, FP: overall.fp, FN: overall.fn,
		Precision: ratio(overall.tp, overall.tp+overall.fp),
		Recall:    ratio(overall.tp, overall.tp+overall.fn),
		F1:        f1(overall.tp, overall.fp, overall.fn),
	}
	rep.ByLanguage, rep.ByCategory, rep.ByPrimitive = byLang.list(), byCat.list(), byPrim.list()
	rep.MacroLanguage, rep.MacroCategory = macro(rep.ByLanguage), macro(rep.ByCategory)

	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	sort.Strings(names)
	rep.FieldAccuracy = []Field{}
	for _, k := range names {
		ft := fields[k]
		rep.FieldAccuracy = append(rep.FieldAccuracy, Field{Name: k, Total: ft.total, Correct: ft.correct, Accuracy: ratio(ft.correct, ft.total)})
	}
	rep.Flags = fl
	rep.Flags.Precision = ratio(fl.Agreed, fl.Reported)
	rep.Flags.Recall = ratio(fl.Agreed, fl.Expected)
	rep.Coverage.Coverage = ratio(rep.Coverage.ResolvedAnswers, rep.Coverage.AnswerableCases)
	rep.Coverage.RecallOnResolved = ratio(rep.Outcomes.Matched, rep.Coverage.ResolvedAnswers)
	rep.TN.FalsePositiveRate = ratio(rep.TN.CasesHit, rep.TN.Cases)
	rep.TN.FalsePositiveRateDef = "TN cases with at least one finding on them / TN cases"
	rep.Unknown.CorrectAbstentionRate = ratio(rep.Unknown.Abstained, rep.Unknown.Cases)
}

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

func pct(v *float64) string {
	if v == nil {
		return "   n/a"
	}
	return fmt.Sprintf("%6.3f", *v)
}

func (r *Report) writeGroups(b *strings.Builder, title string, gs []Group) {
	fmt.Fprintf(b, "\n%s\n", title)
	fmt.Fprintf(b, "  %-16s %5s %5s %5s  %6s %6s %6s\n", "", "TP", "FP", "FN", "prec", "recall", "F1")
	for _, g := range gs {
		fmt.Fprintf(b, "  %-16s %5d %5d %5d  %s %s %s\n", g.Name, g.TP, g.FP, g.FN, pct(g.Precision), pct(g.Recall), pct(g.F1))
	}
}

// WriteText writes the readable report. details adds the lists of missed
// cases and false positives.
func (r *Report) WriteText(w io.Writer, details bool) error {
	var b strings.Builder
	if r.Headline {
		fmt.Fprintf(&b, "Score: %s mode (line tolerance 0), the headline number\n", r.Mode)
	} else {
		fmt.Fprintf(&b, "Score: %s, NOT the headline number (strict mode is)\n", r.Mode)
	}
	fmt.Fprintf(&b, "Labels:   %d cases (%d TP, %d TN, %d UNK) in %d directories\n",
		r.Truth.Cases, r.Truth.TP, r.Truth.TN, r.Truth.UNK, len(r.Truth.Languages))
	fmt.Fprintf(&b, "Findings: %d read, %d scored (%d resolved, %d ambiguous, %d unknown)",
		r.Findings.Total, r.Findings.Scored, r.Findings.Resolved, r.Findings.Ambiguous, r.Findings.Unknown)
	if ig := r.Findings.IgnoredMetadata + r.Findings.IgnoredOutside; ig > 0 {
		fmt.Fprintf(&b, "; %d ignored (%d corpus metadata files, %d outside the corpus)",
			ig, r.Findings.IgnoredMetadata, r.Findings.IgnoredOutside)
	}
	b.WriteString("\n\n")
	o := r.Overall
	fmt.Fprintf(&b, "Overall (micro): TP %d  FP %d  FN %d  precision %s  recall %s  F1 %s\n",
		o.TP, o.FP, o.FN, strings.TrimSpace(pct(o.Precision)), strings.TrimSpace(pct(o.Recall)), strings.TrimSpace(pct(o.F1)))
	fmt.Fprintf(&b, "Macro by language: precision %s  recall %s  F1 %s  (%d groups)\n",
		strings.TrimSpace(pct(r.MacroLanguage.Precision)), strings.TrimSpace(pct(r.MacroLanguage.Recall)), strings.TrimSpace(pct(r.MacroLanguage.F1)), r.MacroLanguage.Groups)
	fmt.Fprintf(&b, "Macro by category: precision %s  recall %s  F1 %s  (%d groups)\n",
		strings.TrimSpace(pct(r.MacroCategory.Precision)), strings.TrimSpace(pct(r.MacroCategory.Recall)), strings.TrimSpace(pct(r.MacroCategory.F1)), r.MacroCategory.Groups)
	if r.Bootstrap != nil {
		bs := r.Bootstrap
		fmt.Fprintf(&b, "Bootstrap 95%% intervals (%d resamples, seed %d): precision [%s, %s]  recall [%s, %s]  F1 [%s, %s]\n",
			bs.Resamples, bs.Seed,
			strings.TrimSpace(pct(bs.Precision.Low)), strings.TrimSpace(pct(bs.Precision.High)),
			strings.TrimSpace(pct(bs.Recall.Low)), strings.TrimSpace(pct(bs.Recall.High)),
			strings.TrimSpace(pct(bs.F1.Low)), strings.TrimSpace(pct(bs.F1.High)))
	}
	r.writeGroups(&b, "By language", r.ByLanguage)
	r.writeGroups(&b, "By category", r.ByCategory)
	r.writeGroups(&b, "By primitive", r.ByPrimitive)

	b.WriteString("\nField accuracy among matched findings (only fields the label states)\n")
	for _, f := range r.FieldAccuracy {
		fmt.Fprintf(&b, "  %-10s %4d / %-4d  %s\n", f.Name, f.Correct, f.Total, pct(f.Accuracy))
	}
	fmt.Fprintf(&b, "  flags (set-level): expected %d, reported %d, agreed %d  precision %s  recall %s\n",
		r.Flags.Expected, r.Flags.Reported, r.Flags.Agreed, strings.TrimSpace(pct(r.Flags.Precision)), strings.TrimSpace(pct(r.Flags.Recall)))

	c := r.Coverage
	fmt.Fprintf(&b, "\nCoverage: %d of %d answerable cases got a resolved answer (%s); recall on resolved %s\n",
		c.ResolvedAnswers, c.AnswerableCases, strings.TrimSpace(pct(c.Coverage)), strings.TrimSpace(pct(c.RecallOnResolved)))
	oc := r.Outcomes
	fmt.Fprintf(&b, "Answerable outcomes: matched %d, ambiguous %d, abstained %d, wrong %d, missed %d\n",
		oc.Matched, oc.Ambiguous, oc.Abstained, oc.Wrong, oc.Missed)
	fmt.Fprintf(&b, "True negatives: %d of %d TN cases got a finding (rate %s), %d false-positive findings\n",
		r.TN.CasesHit, r.TN.Cases, strings.TrimSpace(pct(r.TN.FalsePositiveRate)), r.TN.FalsePositives)
	u := r.Unknown
	fmt.Fprintf(&b, "Unknown cases: %d; correct abstention %d (%s), ambiguous %d, guessed %d, silent %d\n",
		u.Cases, u.Abstained, strings.TrimSpace(pct(u.CorrectAbstentionRate)), u.Ambiguous, u.Guessed, u.Missed)

	if details {
		fmt.Fprintf(&b, "\nMissed or wrong answerable cases (%d)\n", len(r.Missed))
		for _, m := range r.Missed {
			fmt.Fprintf(&b, "  %-28s %s:%d  %s  [%s] %s\n", m.ID, m.File, m.Line, m.Outcome, m.Category, m.Algorithm)
		}
		fmt.Fprintf(&b, "\nFalse positives (%d)\n", len(r.FalsePos))
		for _, f := range r.FalsePos {
			fmt.Fprintf(&b, "  %s:%d  %s %s (%s)  %s  [%s] %s\n", f.File, f.Line, f.Rule, f.Algorithm, f.Status, f.Reason, f.Category, f.Case)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
