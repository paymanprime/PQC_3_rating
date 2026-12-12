package validation

import (
	"math"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/score"
)

func publishedProfile(x Rated) (*score.Profile, error) { return score.LookupProfile(x.Profile) }

// TestBacktest13: the Stage 7 back-test on the synthetic portfolio (X-03,
// X-04 on synthetic data). The real run uses the 30 June snapshot.
func TestBacktest13(t *testing.T) {
	b := 5000
	if raceEnabled || testing.Short() {
		b = 200
	}
	asOf := time.Date(2028, 6, 30, 0, 0, 0, 0, time.UTC)
	port := Portfolio13(300, 2028, asOf)
	r, err := Backtest13(port, len(port), b, publishedProfile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("synthetic portfolio: %d suppliers, %d publishing through %d channels, %d behind a CDN; bootstrap %d", r.Suppliers, r.Publishing, r.Channels, r.Edges.Suppliers, r.B)
	for _, c := range r.Comparisons {
		t.Logf("%-55s tau %.3f  mean |d| %.2f  |d|>1: %d  bands: %d of %d", c.Name, c.Tau, c.MeanAbs, c.Over1, c.BandChange, c.N)
	}
	in := r.Incentive
	t.Logf("incentive: %d current-algorithm channels, %d lowered under 1.3, %d every key counted; %d post-quantum, %d raise; %d penalised",
		in.Current, in.Lowered, in.NaiveLowered, in.PQ, in.Raised, in.Penalised)
	t.Logf("edges alone: %d suppliers, %d lowered, mean %+.2f, %d band changes; notices %d", r.Edges.Suppliers, r.Edges.Lowered, r.Edges.MeanChange, r.Edges.Bands, len(r.Notices))
	if !r.Pass() {
		t.Fatalf("back-test fails: identical %v, lowered %d", r.Identical, in.Lowered)
	}
	if c := r.Comparisons[0]; c.Tau != 1 || c.MeanAbs != 0 || c.BandChange != 0 {
		t.Errorf("1.1 with and without the new kind: %+v", c)
	}
	if in.NaiveLowered == 0 || in.PQ == 0 || in.Raised != in.PQ || in.Penalised == 0 {
		t.Errorf("the incentive check is not checking: %+v", in)
	}
	if r.Edges.Suppliers == 0 || r.Edges.Lowered != r.Edges.Suppliers {
		t.Errorf("edges: %+v", r.Edges)
	}
	// X-04: the notice list is exactly the set whose band changes or whose
	// score moves by more than a point, and each names its causes.
	listed := map[string]Notice{}
	for _, n := range r.Notices {
		listed[n.Supplier] = n
	}
	m11, m13 := score.Method11(), score.Method13()
	m11.B, m13.B = b, b
	p, _ := score.LookupProfile(score.DefaultProfile)
	want := 0
	for _, x := range port {
		a, c := score.Score(x.Snapshot, p, m11)
		_ = c
		d, _ := score.Score(x.Snapshot, p, m13)
		moves := a.Band != d.Band || math.Abs(d.Score-a.Score) > 1
		if moves {
			want++
		}
		n, ok := listed[x.Supplier]
		if moves != ok {
			t.Errorf("%s: moves %v, listed %v", x.Supplier, moves, ok)
		}
		if ok && len(n.Findings) == 0 {
			t.Errorf("%s: listed without a cause", x.Supplier)
		}
	}
	if want != len(r.Notices) || want == 0 {
		t.Errorf("%d notices, want %d", len(r.Notices), want)
	}
	if md := r.Markdown(); len(md) < 500 {
		t.Error("the published back-test is empty")
	}
}
