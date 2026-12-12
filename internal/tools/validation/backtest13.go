package validation

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/score"
)

// The back-test of method 1.3 (Stage 7 plan, "Back-test"; X-03, X-04): on
// the portfolio frozen on 30 June, what 1.3 changes against 1.1 under each
// buyer's own profile; that 1.1 is bit-identical with the new asset kind
// and the CDN marks present; the incentive test, which must find no channel
// signed with a current algorithm scoring below the same supplier unsigned;
// what the automatic edges alone do; and the notice list, every buyer and
// supplier whose band changes or whose score moves by more than one point.

// Incentive is the incentive test's outcome, channel by channel, point scores.
type Incentive struct {
	Current      int `json:"current"`       // channels signed with a current algorithm
	Lowered      int `json:"lowered"`       // of those, how many score below unsigned under 1.3 (must be 0)
	NaiveLowered int `json:"naive_lowered"` // the same, every key counted at its level (rejected)
	PQ           int `json:"post_quantum"`  // channels signed post-quantum
	Raised       int `json:"raised"`        // of those, how many raise the score under 1.3
	Penalised    int `json:"penalised"`     // DSA, RSA below 2,048, SHA-1: lowered on purpose
}

// Edges is what the automatic CDN edges alone do: 1.3 without software
// assets against 1.1.
type Edges struct {
	Suppliers  int     `json:"suppliers"` // with an endpoint the graph sees behind a CDN
	Lowered    int     `json:"lowered"`
	MeanChange float64 `json:"mean_change"`
	Bands      int     `json:"band_changes"`
}

// Backtest13Report is the back-test's outcome.
type Backtest13Report struct {
	AsOf        time.Time    `json:"as_of"`
	Suppliers   int          `json:"suppliers"`
	Synthetic   int          `json:"synthetic"`
	Channels    int          `json:"channels"`
	Publishing  int          `json:"publishing"` // suppliers with at least one channel
	B           int          `json:"bootstrap"`
	Comparisons []Comparison `json:"comparisons"`
	Identical   bool         `json:"identical_11"` // 1.1 with and without the new kind and marks: every bit equal
	Incentive   Incentive    `json:"incentive"`
	Edges       Edges        `json:"edges"`
	Notices     []Notice     `json:"notices"`
}

// Pass: 1.1 is unchanged, and no channel signed with a current algorithm
// lowers a score (M-1, X-03, X-04).
func (r *Backtest13Report) Pass() bool { return r.Identical && r.Incentive.Lowered == 0 }

// naive13 is the rejected alternative: every signing key counted at its level.
func naive13() score.Method {
	m := score.Method13()
	m.Version = "1.3.0-every-key-counted"
	m.DNSSECPenaltyMax = 1
	return m
}

// withoutStage7 removes what Stage 7 adds to a snapshot: software-signing
// assets and the graph's CDN marks.
func withoutStage7(s score.Snapshot) score.Snapshot {
	out := s
	out.Assets = nil
	for _, a := range s.Assets {
		if a.Kind != score.AssetSoftwareSigning {
			out.Assets = append(out.Assets, a)
		}
	}
	out.Endpoints = append([]score.Endpoint(nil), s.Endpoints...)
	for i := range out.Endpoints {
		out.Endpoints[i].CDN = ""
	}
	return out
}

func withoutSoftware(s score.Snapshot) score.Snapshot {
	out := withoutStage7(s)
	out.Endpoints = s.Endpoints
	return out
}

// Backtest13 runs the comparisons. prof resolves a rating's profile by the
// name and hash it records (custom profiles included); b is the bootstrap
// size (5,000 for the real run).
func Backtest13(port []Rated, synthetic, b int, prof func(x Rated) (*score.Profile, error)) (*Backtest13Report, error) {
	if len(port) < 3 {
		return nil, fmt.Errorf("backtest: %d ratings is too few", len(port))
	}
	r := &Backtest13Report{Suppliers: len(port), Synthetic: synthetic, B: b}
	nist, err := score.LookupProfile("nist-ir8547")
	if err != nil {
		return nil, err
	}
	profiles := make([]*score.Profile, len(port))
	for i, x := range port {
		if x.Snapshot.AsOf.After(r.AsOf) {
			r.AsOf = x.Snapshot.AsOf
		}
		n := 0
		for _, a := range x.Snapshot.Assets {
			if a.Kind == score.AssetSoftwareSigning {
				n++
			}
		}
		r.Channels += n
		if n > 0 {
			r.Publishing++
		}
		if profiles[i], err = prof(x); err != nil {
			return nil, fmt.Errorf("%s/%s: %w", x.Tenant, x.Supplier, err)
		}
	}
	run := func(m score.Method, snap func(score.Snapshot) score.Snapshot, nistProfile bool) ([]score.Rating, error) {
		m.B = b
		out := make([]score.Rating, len(port))
		for i, x := range port {
			p := profiles[i]
			if nistProfile {
				p = nist
			}
			s := x.Snapshot
			if snap != nil {
				s = snap(s)
			}
			rt, err := score.Score(s, p, m)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", x.Tenant, x.Supplier, err)
			}
			out[i] = rt
		}
		return out, nil
	}
	r11, err := run(score.Method11(), nil, false)
	if err != nil {
		return nil, err
	}
	r11bare, err := run(score.Method11(), withoutStage7, false)
	if err != nil {
		return nil, err
	}
	r13, err := run(score.Method13(), nil, false)
	if err != nil {
		return nil, err
	}
	rNaive, err := run(naive13(), nil, false)
	if err != nil {
		return nil, err
	}
	rEdges, err := run(score.Method13(), withoutSoftware, false)
	if err != nil {
		return nil, err
	}
	rNIST, err := run(score.Method13(), nil, true)
	if err != nil {
		return nil, err
	}
	r.Identical = true
	for i := range r11 {
		a, c := r11[i], r11bare[i]
		if math.Float64bits(a.Score) != math.Float64bits(c.Score) || math.Float64bits(a.Lo) != math.Float64bits(c.Lo) ||
			math.Float64bits(a.Hi) != math.Float64bits(c.Hi) || a.Band != c.Band {
			r.Identical = false
		}
	}
	for _, c := range []struct {
		name string
		a, b []score.Rating
	}{
		{"1.1 with and without the new asset kind and CDN marks", r11bare, r11},
		{"1.1 to 1.3", r11, r13},
		{"1.1 to 1.3, every signing key counted (rejected)", r11, rNaive},
		{"1.1 to 1.3, CDN edges only", r11, rEdges},
		{"1.3, each buyer's profile to NIST IR 8547", r13, rNIST},
	} {
		cmp, err := compare(c.name, c.a, c.b)
		if err != nil {
			return nil, err
		}
		r.Comparisons = append(r.Comparisons, cmp)
	}
	// What the edges alone do.
	var sum float64
	for i, x := range port {
		marked := false
		for _, e := range x.Snapshot.Endpoints {
			marked = marked || (e.CDN != "" && !e.Edge && e.OriginLeg < score.E3)
		}
		if !marked {
			continue
		}
		r.Edges.Suppliers++
		d := rEdges[i].Score - r11[i].Score
		sum += d
		if d < -1e-9 {
			r.Edges.Lowered++
		}
		if rEdges[i].Band != r11[i].Band {
			r.Edges.Bands++
		}
	}
	if r.Edges.Suppliers > 0 {
		r.Edges.MeanChange = sum / float64(r.Edges.Suppliers)
	}
	// The notice list, 1.1 to 1.3.
	for i, x := range port {
		a, c := r11[i], r13[i]
		if a.Band == c.Band && math.Abs(c.Score-a.Score) <= 1 {
			continue
		}
		r.Notices = append(r.Notices, Notice{Tenant: x.Tenant, Supplier: x.Supplier, Name: x.Name, Profile: x.Profile,
			From: round2(a.Score), FromBand: a.Band, ToScore: round2(c.Score), ToBand: c.Band, BandMoves: a.Band != c.Band,
			Findings: newFindings(a.Findings, c.Findings)})
	}
	r.Incentive, err = incentive(port, profiles)
	return r, err
}

// incentive scores each channel with and without its asset, point scores
// only, under 1.3 and the rejected alternative.
func incentive(port []Rated, profiles []*score.Profile) (Incentive, error) {
	var in Incentive
	m13, mn := score.Method13(), naive13()
	m13.B, mn.B = 1, 1
	for i, x := range port {
		p := profiles[i]
		for _, ch := range x.Snapshot.Assets {
			if ch.Kind != score.AssetSoftwareSigning {
				continue
			}
			unsigned := x.Snapshot
			unsigned.Assets = nil
			for _, y := range x.Snapshot.Assets {
				if y.Kind != score.AssetSoftwareSigning {
					unsigned.Assets = append(unsigned.Assets, y)
				}
			}
			one := unsigned
			one.Assets = append(append([]score.Asset(nil), unsigned.Assets...), ch)
			level := 1.0
			for _, k := range ch.Keys {
				l, err := p.KeyLevel(k)
				if err != nil {
					return in, err
				}
				level = math.Min(level, l)
			}
			switch {
			case level <= m13.DNSSECPenaltyMax:
				in.Penalised++
				continue
			case level >= m13.DNSSECCreditMin:
				in.PQ++
				with, err := score.Score(one, p, m13)
				if err != nil {
					return in, err
				}
				without, err := score.Score(unsigned, p, m13)
				if err != nil {
					return in, err
				}
				if with.Score > without.Score+1e-9 {
					in.Raised++
				}
				continue
			}
			in.Current++
			for _, c := range []struct {
				m   score.Method
				cnt *int
			}{{m13, &in.Lowered}, {mn, &in.NaiveLowered}} {
				with, err := score.Score(one, p, c.m)
				if err != nil {
					return in, err
				}
				without, err := score.Score(unsigned, p, c.m)
				if err != nil {
					return in, err
				}
				if with.Score < without.Score-1e-9 {
					*c.cnt++
				}
			}
		}
	}
	return in, nil
}

// Portfolio13 is Portfolio11 with what method 1.3 reads, in proportions of
// our own choosing until the real portfolio is read (Stage 7 plan, table
// "Method 1.3 on the synthetic portfolio"): 45% of suppliers publish
// through one to three channels (RSA-4096 34%, ECDSA P-256 25%, RSA-3072
// 14%, RSA-2048 10%, Ed25519 7%, DSA 3%, RSA-1024 2%, composite ML-DSA 3%,
// LMS 2%), 60% of them declared; and 87% of suppliers have browser-facing
// endpoints the graph sees behind a CDN, each with probability 0.7.
func Portfolio13(n int, seed uint64, asOf time.Time) []Rated {
	port := Portfolio11(n, seed, asOf)
	ra := rand.New(rand.NewPCG(13, seed))
	keys := []score.Key{{Alg: "rsa", Bits: 4096}, {Alg: "ecdsa", Param: "P-256"}, {Alg: "rsa", Bits: 3072}, {Alg: "rsa", Bits: 2048},
		{Alg: "ed25519"}, {Alg: "dsa"}, {Alg: "rsa", Bits: 1024}, {Alg: "composite", Param: "ML-DSA-65+Ed25519"}, {Alg: "lms"}}
	w := []float64{0.34, 0.25, 0.14, 0.10, 0.07, 0.03, 0.02, 0.03, 0.02}
	pick := func() score.Key {
		u := ra.Float64()
		for i, x := range w {
			if u < x {
				return keys[i]
			}
			u -= x
		}
		return keys[len(keys)-1]
	}
	cdns := []string{"cloudflare", "akamai", "aws-cloudfront", "fastly", "azure-front-door"}
	for i := range port {
		s := &port[i].Snapshot
		s.Assets = append([]score.Asset(nil), s.Assets...)
		if ra.Float64() < 0.45 {
			for j, k := 0, 1+ra.IntN(3); j < k; j++ {
				s.Assets = append(s.Assets, score.Asset{ID: fmt.Sprintf("sw:%c", 'a'+j), Kind: score.AssetSoftwareSigning, Omega: 0.6,
					Declared: ra.Float64() < 0.6, ObservedAt: asOf, Keys: []score.Key{pick()}})
			}
		}
		s.Endpoints = append([]score.Endpoint(nil), s.Endpoints...)
		if ra.Float64() < 0.87 {
			cdn := cdns[ra.IntN(len(cdns))]
			for j := range s.Endpoints {
				if e := &s.Endpoints[j]; e.KEX != nil && e.KEX.Protocol == "tls" && !e.Edge && ra.Float64() < 0.7 {
					e.CDN = cdn
				}
			}
		}
	}
	return port
}

// Markdown is the published back-test.
func (r *Backtest13Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Method 1.3 back-test\n\nPortfolio as of %s: %d ratings", r.AsOf.UTC().Format("2 January 2006"), r.Suppliers)
	if r.Synthetic > 0 {
		fmt.Fprintf(&b, " (%d synthetic)", r.Synthetic)
	}
	fmt.Fprintf(&b, "; %d suppliers publish software through %d signed channels; %d have endpoints the fourth-party graph sees behind a CDN. Bootstrap %d resamples.\n\n",
		r.Publishing, r.Channels, r.Edges.Suppliers, r.B)
	b.WriteString("| Comparison | tau | mean abs change | 5th to 95th | largest | more than 1 point | bands changed |\n|---|---|---|---|---|---|---|\n")
	for _, c := range r.Comparisons {
		fmt.Fprintf(&b, "| %s | %.3f | %.2f | %+.2f to %+.2f | %+.2f | %d | %d of %d |\n", c.Name, c.Tau, c.MeanAbs, c.P5, c.P95, c.Max, c.Over1, c.BandChange, c.N)
	}
	same := "every rating is bit-identical"
	if !r.Identical {
		same = "**some ratings differ: method 1.1 has read the new asset kind or the CDN marks**"
	}
	fmt.Fprintf(&b, "\n## Method 1.1 is unchanged (X-03)\n\nScored by 1.1 with and without the software-signing assets and the CDN marks, %s.\n", same)
	fmt.Fprintf(&b, "\n## Signing software never lowers a score (X-04)\n\n%d channels are signed with a current algorithm. Under 1.3, %d of them score below the same supplier unsigned. "+
		"Counting every key at its level (rejected) would lower %d. All %d post-quantum channels were checked; %d raise the score. %d channels signed with DSA, RSA below 2,048 bits or SHA-1 are lowered on purpose.\n",
		r.Incentive.Current, r.Incentive.Lowered, r.Incentive.NaiveLowered, r.Incentive.PQ, r.Incentive.Raised, r.Incentive.Penalised)
	fmt.Fprintf(&b, "\n## Automatic edges\n\nMarking the endpoints behind a CDN as edges lowers %d of %d suppliers until the origin leg has evidence (mean %+.2f), and changes %d bands. Each letter says what lifts it.\n",
		r.Edges.Lowered, r.Edges.Suppliers, r.Edges.MeanChange, r.Edges.Bands)
	fmt.Fprintf(&b, "\n## Notice list (X-04)\n\n%d buyer-supplier pairs: the band changes, or the score moves by more than one point, from 1.1 to 1.3.\n\n", len(r.Notices))
	if len(r.Notices) > 0 {
		b.WriteString("| Buyer | Supplier | 1.1 | 1.3 | Causes |\n|---|---|---|---|---|\n")
		for _, n := range r.Notices {
			var causes []string
			for _, f := range n.Findings {
				causes = append(causes, f.Code+" "+f.Ref)
			}
			fmt.Fprintf(&b, "| %s | %s | %.2f %s | %.2f %s | %s |\n", n.Tenant, n.Name, n.From, n.FromBand, n.ToScore, n.ToBand, strings.Join(causes, "; "))
		}
	}
	b.WriteString("\nThe bootstrap's seed names the method version, so a lower bound can move by about 0.15 between versions where the point score does not; that is seed noise, not a method effect.\n")
	return b.String()
}
