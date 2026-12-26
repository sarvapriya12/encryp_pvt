package score

import (
	"math"
	"math/rand"
	"sort"
)

// bootstrap resamples scoring units (one per label, plus one per unlabelled
// false positive) with replacement and reports 95 percent percentile
// intervals for the micro metrics. A fixed seed makes it reproducible.
// Resamples where a metric is undefined are left out of that metric.
func bootstrap(cases []caseState, fsts []findingState, n int, seed int64) *BootstrapStats {
	type unit struct{ tp, fp, fn int }
	var units []unit
	for i := range cases {
		cs := &cases[i]
		u := unit{fp: cs.fps}
		if cs.c.answerable() {
			if cs.outcome == OutMatched {
				u.tp = 1
			} else {
				u.fn = 1
			}
		}
		units = append(units, u)
	}
	for i := range fsts {
		if !fsts[i].ignored && fsts[i].fpReason != "" && fsts[i].fpCase < 0 {
			units = append(units, unit{fp: 1})
		}
	}
	rng := rand.New(rand.NewSource(seed))
	var ps, rs, fs []float64
	for r := 0; r < n; r++ {
		var tp, fp, fn int
		for range units {
			u := units[rng.Intn(len(units))]
			tp, fp, fn = tp+u.tp, fp+u.fp, fn+u.fn
		}
		if tp+fp > 0 {
			ps = append(ps, float64(tp)/float64(tp+fp))
		}
		if tp+fn > 0 {
			rs = append(rs, float64(tp)/float64(tp+fn))
		}
		if 2*tp+fp+fn > 0 {
			fs = append(fs, float64(2*tp)/float64(2*tp+fp+fn))
		}
	}
	return &BootstrapStats{
		Resamples: n, Seed: seed,
		Precision: interval(ps), Recall: interval(rs), F1: interval(fs),
	}
}

func interval(xs []float64) Interval {
	if len(xs) == 0 {
		return Interval{}
	}
	sort.Float64s(xs)
	at := func(q float64) *float64 {
		return round6(xs[int(math.Floor(q*float64(len(xs)-1)))])
	}
	return Interval{Low: at(0.025), High: at(0.975)}
}
