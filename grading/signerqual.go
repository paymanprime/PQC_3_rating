package grading

// The second signer (Stage 7 plan, "The second signer"; Q-1, X-08). The
// trainee, the evidence analyst, grades as usual; the first signer re-grades
// a larger share blind; and the trainee signs alone only when agreement is
// high enough with a margin for sampling error, holds week by week, is exact
// on the items that move a band, and leans neither way. The rule is the
// kit's (signerqual), on this package's kappa.

import (
	"math"
	"math/rand/v2"
	"sort"
)

// QualPair is one item graded by both: the trainee first, the first signer
// blind.
type QualPair struct {
	ID                  string `json:"id,omitempty"`
	Week                int    `json:"week"` // weeks since the qualification opened, by the trainee's grade
	Trainee, Signer     int    `json:"-"`    // rubric level: 0, 1, 2 for 0, 1/2, 1
	TraineeGr, SignerGr int    `json:"-"`    // evidence grade: 0..4 for E0..E4
	BandMoving          bool   `json:"band"` // the trainee's grade moved a buyer's band
}

// Rule is the qualification rule. Defaults are in DefaultRule.
type Rule struct {
	MinPairs, MinWeeks int
	KappaLower         float64 // the 95% lower bound must reach this, on rubric and on grade
	WeekFloor          float64 // no week with at least 10 pairs below this
	BandExact          float64 // exact agreement on band-moving items
	BiasP              float64 // a sign test below this p-value is a lean
}

// DefaultRule is the plan's: 150 pairs over six weeks; lower bounds of 0.80
// (V3's target); no week of ten or more pairs below 0.70; 85% exact on items
// that move a band; and a sign test with p above 0.01.
var DefaultRule = Rule{MinPairs: 150, MinWeeks: 6, KappaLower: Target, WeekFloor: 0.70, BandExact: 0.85, BiasP: 0.01}

// TrainingRate is the default share of the trainee's grades the first
// signer re-grades blind during qualification: about 200 items over the
// thirteen weeks at the analyst's pace (the plan's estimate).
const TrainingRate = 0.30

// WeekPairs is the fewest pairs a week is judged on for the week floor.
const WeekPairs = 10

// kappaOf is linear-weighted kappa, zero when it cannot be computed.
func kappaOf(a, b []int, k int) float64 {
	v, err := kappa(a, b, k)
	if err != nil {
		return 0
	}
	return v
}

// BootstrapLower is the 2.5th percentile of the weighted kappa over B
// resamples of the pairs, seeded so a decision reproduces.
func BootstrapLower(a, b []int, k, B int, seed uint64) float64 {
	n := len(a)
	if n == 0 {
		return 0
	}
	rg := rand.New(rand.NewPCG(seed, 17))
	ks := make([]float64, B)
	x, y := make([]int, n), make([]int, n)
	for r := 0; r < B; r++ {
		for i := 0; i < n; i++ {
			j := rg.IntN(n)
			x[i], y[i] = a[j], b[j]
		}
		ks[r] = kappaOf(x, y, k)
	}
	sort.Float64s(ks)
	return ks[int(0.025*float64(B))]
}

// signTest is the two-sided binomial p-value of the disagreements' direction.
func signTest(up, down int) float64 {
	n := up + down
	if n == 0 {
		return 1
	}
	k := min(up, down)
	p := 0.0
	for i := 0; i <= k; i++ {
		p += math.Exp(lchoose(n, i) - float64(n)*math.Ln2)
	}
	return math.Min(1, 2*p)
}

func lchoose(n, k int) float64 {
	a, _ := math.Lgamma(float64(n + 1))
	b, _ := math.Lgamma(float64(k + 1))
	c, _ := math.Lgamma(float64(n - k + 1))
	return a - b - c
}

// Decision is the rule applied to a set of pairs.
type Decision struct {
	Qualified bool     `json:"qualified"`
	Pairs     int      `json:"pairs"`
	Weeks     int      `json:"weeks"`
	KRubric   float64  `json:"kappa_rubric"`
	KGrade    float64  `json:"kappa_grade"`
	LRubric   float64  `json:"lower_rubric"` // 95% lower bounds
	LGrade    float64  `json:"lower_grade"`
	WorstWeek float64  `json:"worst_week"`
	BandItems int      `json:"band_items"`
	BandExact float64  `json:"band_exact"`
	BiasP     float64  `json:"bias_p"`
	Up        int      `json:"up"` // grade disagreements where the trainee graded higher
	Down      int      `json:"down"`
	Reasons   []string `json:"reasons"`
	Seed      uint64   `json:"seed"`
}

// Decide applies the rule r to the pairs.
func Decide(ps []QualPair, r Rule, seed uint64) Decision {
	d := Decision{Seed: seed, Reasons: []string{}}
	var ta, sa, tg, sg []int
	weeks := map[int][2][]int{}
	band, bandOK := 0, 0
	for _, p := range ps {
		ta, sa, tg, sg = append(ta, p.Trainee), append(sa, p.Signer), append(tg, p.TraineeGr), append(sg, p.SignerGr)
		w := weeks[p.Week]
		w[0], w[1] = append(w[0], p.Trainee*5+p.TraineeGr), append(w[1], p.Signer*5+p.SignerGr)
		weeks[p.Week] = w
		if p.TraineeGr > p.SignerGr {
			d.Up++
		} else if p.TraineeGr < p.SignerGr {
			d.Down++
		}
		if p.BandMoving {
			band++
			if p.TraineeGr == p.SignerGr && p.Trainee == p.Signer {
				bandOK++
			}
		}
	}
	d.Pairs, d.Weeks, d.BandItems = len(ps), len(weeks), band
	if len(ps) > 0 {
		d.KRubric, d.KGrade = kappaOf(ta, sa, 3), kappaOf(tg, sg, 5)
		d.LRubric, d.LGrade = BootstrapLower(ta, sa, 3, 2000, seed), BootstrapLower(tg, sg, 5, 2000, seed+1)
	}
	d.WorstWeek = 1
	for _, w := range weeks {
		if len(w[0]) >= WeekPairs {
			d.WorstWeek = math.Min(d.WorstWeek, kappaOf(w[0], w[1], 15))
		}
	}
	d.BandExact = 1
	if band > 0 {
		d.BandExact = float64(bandOK) / float64(band)
	}
	d.BiasP = signTest(d.Up, d.Down)
	why := func(c bool, s string) {
		if c {
			d.Reasons = append(d.Reasons, s)
		}
	}
	why(d.Pairs < r.MinPairs, "too few pairs")
	why(d.Weeks < r.MinWeeks, "too few weeks")
	why(d.LRubric < r.KappaLower, "rubric agreement not shown above the bar")
	why(d.LGrade < r.KappaLower, "grade agreement not shown above the bar")
	why(d.WorstWeek < r.WeekFloor, "a week fell below the floor")
	why(d.BandExact < r.BandExact, "band-moving items not graded identically often enough")
	why(d.BiasP < r.BiasP, "grades lean one way")
	d.Qualified = len(d.Reasons) == 0
	return d
}

// Simulate makes n pairs over the given weeks for a trainee who differs from
// the signer by one category with probability off on rubric and on grade,
// and, when lean > 0, grades one level higher with that extra probability.
func Simulate(n, weeks int, off, lean float64, seed uint64) []QualPair {
	rg := rand.New(rand.NewPCG(seed, 29))
	step := func(x, k int, p float64) int {
		if rg.Float64() >= p {
			return x
		}
		if x == 0 || (x < k-1 && rg.IntN(2) == 0) {
			return x + 1
		}
		return x - 1
	}
	var ps []QualPair
	for i := 0; i < n; i++ {
		r := []int{0, 1, 1, 2, 2}[rg.IntN(5)]
		g := []int{1, 2, 2, 3, 3, 4}[rg.IntN(6)]
		p := QualPair{Week: i * weeks / n, Signer: r, SignerGr: g, Trainee: step(r, 3, off), TraineeGr: step(g, 5, off), BandMoving: rg.IntN(10) == 0}
		if lean > 0 && p.TraineeGr < 4 && rg.Float64() < lean {
			p.TraineeGr++
		}
		ps = append(ps, p)
	}
	return ps
}
