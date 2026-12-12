package grading

import "testing"

// TestDecide is the plan's table of simulated trainees (Table "The rule on
// simulated trainees").
func TestDecide(t *testing.T) {
	cases := []struct {
		name      string
		n, weeks  int
		off, lean float64
		want      bool
		reason    string
	}{
		{"steady trainee, 200 pairs over 8 weeks", 200, 8, 0.05, 0, true, ""},
		{"same trainee, only 60 pairs", 60, 3, 0.05, 0, false, "too few pairs"},
		{"careless trainee, one category off 25% of the time", 300, 8, 0.25, 0, false, "rubric agreement not shown above the bar"},
		{"lenient trainee: good agreement, grades lean up", 300, 8, 0.04, 0.10, false, "grades lean one way"},
	}
	for _, c := range cases {
		d := Decide(Simulate(c.n, c.weeks, c.off, c.lean, 1), DefaultRule, 1)
		t.Logf("%-52s kappa rubric %.3f (lower %.3f), grade %.3f (lower %.3f), worst week %.2f, band exact %.2f, lean %d up/%d down p=%.3g -> %v %v",
			c.name, d.KRubric, d.LRubric, d.KGrade, d.LGrade, d.WorstWeek, d.BandExact, d.Up, d.Down, d.BiasP, d.Qualified, d.Reasons)
		if d.Qualified != c.want {
			t.Errorf("%s: qualified %v", c.name, d.Qualified)
		}
		if c.reason != "" && !has(d.Reasons, c.reason) {
			t.Errorf("%s: reasons %v, want %q among them", c.name, d.Reasons, c.reason)
		}
	}
	// The lenient trainee passes both kappa bars (0.868 and 0.835) and the
	// week floor: the sign test stops them.
	d := Decide(Simulate(300, 8, 0.04, 0.10, 1), DefaultRule, 1)
	if d.LRubric < 0.80 || d.LGrade < 0.80 || d.WorstWeek < 0.70 || !has(d.Reasons, "grades lean one way") {
		t.Errorf("lenient trainee: %+v", d)
	}
	// The same pairs and seed decide the same way.
	if e := Decide(Simulate(300, 8, 0.04, 0.10, 1), DefaultRule, 1); e.LRubric != d.LRubric || e.LGrade != d.LGrade {
		t.Errorf("not reproducible: %v %v", e.LRubric, d.LRubric)
	}
	// No pairs: not qualified, and no panic.
	if d := Decide(nil, DefaultRule, 1); d.Qualified || !has(d.Reasons, "too few pairs") {
		t.Errorf("no pairs: %+v", d)
	}
	// A band-moving item graded differently counts against exactness.
	ps := Simulate(200, 8, 0, 0, 3)
	n := 0
	for i := range ps {
		if ps[i].BandMoving && n < 4 {
			ps[i].Trainee = (ps[i].Signer + 1) % 3
			n++
		}
	}
	if d := Decide(ps, DefaultRule, 3); d.BandExact >= 0.85 || !has(d.Reasons, "band-moving items not graded identically often enough") {
		t.Errorf("band items: %d of %d exact (%v) %v", d.BandItems-n, d.BandItems, d.BandExact, d.Reasons)
	}
}

func has(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// TestPairsNeeded: how many pairs until a steady trainee passes the lower
// bound nine times in ten, for each rate of one-category differences (the
// plan's "How many pairs").
func TestPairsNeeded(t *testing.T) {
	if testing.Short() {
		t.Skip("simulation")
	}
	want := map[float64]int{0.04: 60, 0.08: 200}
	for _, off := range []float64{0.04, 0.08, 0.12} {
		need := 0
		for _, n := range []int{60, 100, 150, 200, 300, 400} {
			pass := 0
			for s := uint64(0); s < 40; s++ {
				d := Decide(Simulate(n, 8, off, 0, 100+s), Rule{KappaLower: 0.80, BiasP: 0}, 100+s)
				if d.LRubric >= 0.80 && d.LGrade >= 0.80 {
					pass++
				}
			}
			if pass >= 36 {
				need = n
				break
			}
		}
		t.Logf("one category off %.0f%% of the time: about %d pairs needed (0 = more than 400)", off*100, need)
		if w, ok := want[off]; ok && need > w {
			t.Errorf("off %.2f: %d pairs needed, the plan says about %d", off, need, w)
		}
	}
}
