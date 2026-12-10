package score

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
)

// Options controls one scoring run.
type Options struct {
	// LineTolerance is how many lines a finding may be from a label: 0 is the
	// strict headline mode, 3 the lenient mode.
	LineTolerance int
	// Resolver decides whether two algorithm names are the same family.
	// Nil means NameResolver.
	Resolver FamilyResolver
	// Bootstrap is the number of resamples for confidence intervals; 0 turns
	// them off. Seed makes the resampling reproducible.
	Bootstrap int
	Seed      int64
}

// Outcomes for answerable (TP) cases.
const (
	OutMatched   = "matched"   // a resolved finding with the right family at the right place
	OutAmbiguous = "ambiguous" // an ambiguous finding listed the right family among its candidates
	OutAbstained = "abstained" // the tool said unknown on a case it could have answered
	OutWrong     = "wrong"     // something was reported at the place, but not the right answer
	OutMissed    = "missed"    // nothing was reported at the place
)

// Outcomes for abstention (UNK) cases.
const (
	UnkAbstained = "abstained" // correct: an explicit unknown
	UnkAmbiguous = "ambiguous" // candidates listed, not a guess, not the expected answer
	UnkGuessed   = "guessed"   // a resolved answer where none can be known statically
	UnkMissed    = "missed"    // nothing reported: silence is not an answer
)

// FP reasons.
const (
	ReasonOnTN        = "on-tn-line"
	ReasonGuessedUNK  = "guessed-unk"
	ReasonOnUNK       = "on-unk-line"
	ReasonWrong       = "wrong-answer"
	ReasonDuplicate   = "duplicate"
	ReasonUnlabelled  = "unlabelled"
	unlabelledGroup   = "(unlabelled)"
	noPrimitiveGroup  = "(none)"
	unknownLangGroup  = "(unknown)"
	maxBootstrapLimit = 100000
)

type caseState struct {
	c        Case
	fam      string
	taken    bool
	outcome  string
	answered bool // a resolved finding sits here (right or wrong)
	fps      int  // false positives attributed to this case
}

type findingState struct {
	f        finding.Finding
	path     string
	fam      string
	candFams []string
	assigned bool
	ignored  bool
	fpReason string
	fpCase   int // index into cases, -1 for unlabelled
}

type fieldTally struct{ total, correct int }

// Score matches the findings to the labels and computes the report.
func Score(t *Truth, doc *finding.Document, opt Options) (*Report, error) {
	if t == nil || doc == nil {
		return nil, errors.New("score: truth and findings are required")
	}
	if opt.LineTolerance < 0 {
		return nil, errors.New("score: line tolerance must not be negative")
	}
	if opt.Bootstrap < 0 || opt.Bootstrap > maxBootstrapLimit {
		return nil, fmt.Errorf("score: bootstrap must be between 0 and %d", maxBootstrapLimit)
	}
	res := opt.Resolver
	if res == nil {
		res = NameResolver{}
	}
	tol := opt.LineTolerance

	cases := make([]caseState, len(t.Cases))
	byPath := map[string][]int{}
	for i, c := range t.Cases {
		cases[i] = caseState{c: c, fam: res.Family(c.Expected.Algorithm)}
		byPath[c.Path] = append(byPath[c.Path], i)
	}
	langs := map[string]bool{}
	for _, l := range t.Languages {
		langs[l] = true
	}

	sorted := append([]finding.Finding{}, doc.Findings...)
	finding.Sort(sorted)
	fsts := make([]findingState, len(sorted))
	rep := &Report{Schema: ReportSchema, LineTolerance: tol}
	rep.Findings.Total = len(sorted)
	for i, f := range sorted {
		st := findingState{f: f, path: f.File, fam: res.Family(f.Algorithm), fpCase: -1}
		for _, c := range f.Candidates {
			st.candFams = append(st.candFams, res.Family(c.Algorithm))
		}
		first, rest, _ := strings.Cut(f.File, "/")
		switch {
		case !langs[first] || rest == "":
			st.ignored = true
			rep.Findings.IgnoredOutside++
		case MetadataFile(rest):
			st.ignored = true
			rep.Findings.IgnoredMetadata++
		}
		fsts[i] = st
		if !st.ignored {
			rep.Findings.Scored++
			switch f.Status {
			case finding.StatusResolved:
				rep.Findings.Resolved++
			case finding.StatusAmbiguous:
				rep.Findings.Ambiguous++
			default:
				rep.Findings.Unknown++
			}
		}
	}
	if rep.Findings.Total > 0 && rep.Findings.Scored == 0 {
		return nil, fmt.Errorf("none of the %d findings is under a corpus directory (%s); finding paths must be relative to the --truth directory, for example %s/%s",
			rep.Findings.Total, strings.Join(t.Languages, ", "), t.Languages[0], "<file>")
	}

	// assign pairs free findings with free cases that satisfy elig, nearest
	// line first, ties broken by canonical finding order then truth order, so
	// the result is deterministic and one-to-one.
	assign := func(elig func(*findingState, *caseState) bool, on func(fi, ci int)) {
		type pair struct{ f, c, d int }
		var pairs []pair
		for fi := range fsts {
			fs := &fsts[fi]
			if fs.assigned || fs.ignored {
				continue
			}
			for _, ci := range byPath[fs.path] {
				cs := &cases[ci]
				if cs.taken {
					continue
				}
				d := abs(fs.f.Line - cs.c.Line)
				if d <= tol && elig(fs, cs) {
					pairs = append(pairs, pair{fi, ci, d})
				}
			}
		}
		sort.Slice(pairs, func(a, b int) bool {
			x, y := pairs[a], pairs[b]
			if x.d != y.d {
				return x.d < y.d
			}
			if x.f != y.f {
				return x.f < y.f
			}
			return x.c < y.c
		})
		for _, p := range pairs {
			if fsts[p.f].assigned || cases[p.c].taken {
				continue
			}
			fsts[p.f].assigned = true
			cases[p.c].taken = true
			on(p.f, p.c)
		}
	}
	famOK := func(fs *findingState, cs *caseState) bool {
		return cs.c.Expected.Algorithm == "" || (fs.fam != "" && fs.fam == cs.fam)
	}
	candOK := func(fs *findingState, cs *caseState) bool {
		if cs.c.Expected.Algorithm == "" {
			return true
		}
		for _, f := range fs.candFams {
			if f == cs.fam {
				return true
			}
		}
		return false
	}
	status := func(s string) func(*findingState, *caseState) bool {
		return func(fs *findingState, cs *caseState) bool { return fs.f.Status == s }
	}
	and := func(a, b func(*findingState, *caseState) bool) func(*findingState, *caseState) bool {
		return func(fs *findingState, cs *caseState) bool { return a(fs, cs) && b(fs, cs) }
	}
	isAnswerable := func(_ *findingState, cs *caseState) bool { return cs.c.answerable() }
	isAbstain := func(_ *findingState, cs *caseState) bool { return cs.c.abstain() }

	fields := map[string]*fieldTally{}
	var flagStats FlagStats

	// P1: a resolved finding with the right family on an answerable case.
	assign(and(and(status(finding.StatusResolved), isAnswerable), famOK), func(fi, ci int) {
		cases[ci].outcome, cases[ci].answered = OutMatched, true
		scoreFields(&fsts[fi].f, &cases[ci].c, res, fields, &flagStats)
	})
	// P2: an ambiguous finding that lists the right family.
	assign(and(and(status(finding.StatusAmbiguous), isAnswerable), candOK), func(_, ci int) {
		cases[ci].outcome = OutAmbiguous
	})
	// P3: an explicit unknown where the right answer is unknown.
	assign(and(status(finding.StatusUnknown), isAbstain), func(_, ci int) { cases[ci].outcome = UnkAbstained })
	// P4: an ambiguous finding where the right answer is unknown.
	assign(and(status(finding.StatusAmbiguous), isAbstain), func(_, ci int) { cases[ci].outcome = UnkAmbiguous })
	// P5: a resolved finding where nothing can be known statically: a guess.
	assign(and(status(finding.StatusResolved), isAbstain), func(fi, ci int) {
		cases[ci].outcome = UnkGuessed
		fsts[fi].fpReason, fsts[fi].fpCase = ReasonGuessedUNK, ci
		cases[ci].fps++
	})
	// P6: an unknown on a case the tool could have answered: a miss, not a false positive.
	assign(and(status(finding.StatusUnknown), isAnswerable), func(_, ci int) { cases[ci].outcome = OutAbstained })

	// Everything left is a false positive. Attribute each to the nearest
	// label in the same file (a free case before a taken one on a tie).
	for fi := range fsts {
		fs := &fsts[fi]
		if fs.assigned || fs.ignored {
			continue
		}
		fs.assigned = true
		best, bestD, bestTaken := -1, 0, false
		for _, ci := range byPath[fs.path] {
			d := abs(fs.f.Line - cases[ci].c.Line)
			if d > tol {
				continue
			}
			if best < 0 || d < bestD || (d == bestD && bestTaken && !cases[ci].taken) {
				best, bestD, bestTaken = ci, d, cases[ci].taken
			}
		}
		fs.fpCase = best
		if best < 0 {
			fs.fpReason = ReasonUnlabelled
			continue
		}
		cs := &cases[best]
		cs.fps++
		switch {
		case cs.c.Label == LabelTN:
			fs.fpReason = ReasonOnTN
		case cs.c.abstain():
			fs.fpReason = ReasonOnUNK
		case cs.taken:
			fs.fpReason = ReasonDuplicate
		default:
			fs.fpReason = ReasonWrong
			cs.outcome = OutWrong
			if fs.f.Status == finding.StatusResolved {
				cs.answered = true
			}
		}
	}
	for i := range cases {
		if cases[i].outcome == "" {
			if cases[i].c.abstain() {
				cases[i].outcome = UnkMissed
			} else if cases[i].c.answerable() {
				cases[i].outcome = OutMissed
			}
		}
	}

	buildReport(rep, t, cases, fsts, fields, flagStats)
	if opt.Bootstrap > 0 {
		rep.Bootstrap = bootstrap(cases, fsts, opt.Bootstrap, opt.Seed)
	}
	return rep, nil
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func eqFold(a, b string) bool { return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) }

// paddingKey folds the spellings of one padding scheme: RSAES-PKCS1-v1_5 and
// PKCS1v15, RSAES-OAEP and OAEP, PKCS5Padding and PKCS5.
func paddingKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(strings.TrimPrefix(s, "rsaes-"), "padding")
	return strings.NewReplacer("-", "", "_", "").Replace(s)
}

// scoreFields compares the fields a label states with what the finding says.
// A field the label does not state is not scored.
func scoreFields(f *finding.Finding, c *Case, res FamilyResolver, tallies map[string]*fieldTally, fl *FlagStats) {
	tally := func(name string, stated, ok bool) {
		if !stated {
			return
		}
		t := tallies[name]
		if t == nil {
			t = &fieldTally{}
			tallies[name] = t
		}
		t.total++
		if ok {
			t.correct++
		}
	}
	e := c.Expected
	tally("mode", e.Mode != "", eqFold(f.Mode, e.Mode))
	tally("key_bits", e.KeyBits != 0, f.KeyBits == e.KeyBits)
	tally("curve", e.Curve != "", eqFold(f.Curve, e.Curve))
	tally("hash", e.Hash != "", f.Hash != "" && res.Family(f.Hash) == res.Family(e.Hash))
	tally("padding", e.Padding != "", paddingKey(f.Padding) == paddingKey(e.Padding))
	tally("primitive", e.Primitive != "", eqFold(f.Primitive, e.Primitive))
	tally("evidence", e.Evidence != "", f.Evidence == e.Evidence)
	tally("context", true, f.Context == c.Context)

	want, got := flagSet(c.ExpectFlags), flagSet(f.Flags)
	same := len(want) == len(got)
	for k := range want {
		if got[k] {
			fl.Agreed++
		} else {
			same = false
		}
	}
	fl.Expected += len(want)
	fl.Reported += len(got)
	tally("flags", true, same)
}

func flagSet(fs []string) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f] = true
	}
	return m
}

func ratio(num, den int) *float64 {
	if den == 0 {
		return nil
	}
	return round6(float64(num) / float64(den))
}

func round6(x float64) *float64 {
	v := math.Round(x*1e6) / 1e6
	return &v
}

func f1(tp, fp, fn int) *float64 {
	return ratio(2*tp, 2*tp+fp+fn)
}
