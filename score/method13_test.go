package score

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

func sw(id string, declared bool, asOf time.Time, k ...Key) Asset {
	return Asset{ID: id, Kind: AssetSoftwareSigning, Omega: 0.6, Declared: declared, ObservedAt: asOf, Keys: k}
}

func sameBits(a, b Rating) bool {
	return math.Float64bits(a.Score) == math.Float64bits(b.Score) && math.Float64bits(a.Lo) == math.Float64bits(b.Lo) &&
		math.Float64bits(a.Hi) == math.Float64bits(b.Hi) && a.Band == b.Band
}

// TestMethod13SoftwareSigning: the neutral rule of method 1.1's DNSSEC zones,
// applied to the keys a supplier signs software with (Stage 7 plan, "Method
// 1.3"): current algorithms are reported and left out; disallowed ones
// lower the score; post-quantum ones raise it.
func TestMethod13SoftwareSigning(t *testing.T) {
	asOf := time.Date(2028, 6, 30, 0, 0, 0, 0, time.UTC)
	p := profile(t)
	plain, err := Score(base11(asOf), p, Method13())
	if err != nil {
		t.Fatal(err)
	}
	with := func(a ...Asset) Rating {
		s := base11(asOf)
		s.Assets = a
		r, err := Score(s, p, Method13())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, k := range []Key{{Alg: "rsa", Bits: 4096}, {Alg: "rsa", Bits: 2048}, {Alg: "ecdsa", Param: "P-256"}, {Alg: "ecdsa", Param: "P-384"},
		{Alg: "ed25519"}, {Alg: "ed448"}, {Alg: "rsa", Bits: 3072}} {
		r := with(sw("apt", true, asOf, k))
		if !sameBits(r, plain) {
			t.Errorf("%+v: a channel signed with a current algorithm moved the rating (%.4f vs %.4f)", k, r.Score, plain.Score)
		}
		if !hasFinding(r, "SWSIGNEUTRAL", "apt") {
			t.Errorf("%+v: no SWSIGNEUTRAL finding", k)
		}
	}
	for _, k := range []Key{{Alg: "dsa"}, {Alg: "rsa", Bits: 1024}, {Alg: "rsa", Bits: 4096, SHA1: true}} {
		if r := with(sw("apt", true, asOf, k)); r.S[2] >= plain.S[2] || !hasFinding(r, "SWSIGWEAK", "apt") {
			t.Errorf("%+v: a disallowed signing key should lower S2, and say so", k)
		}
	}
	for _, k := range []Key{{Alg: "composite", Param: "ML-DSA-65+Ed25519"}, {Alg: "lms"}, {Alg: "ml-dsa", Param: "ML-DSA-87"}, {Alg: "slh-dsa"}} {
		if r := with(sw("oci", true, asOf, k)); r.S[2] <= plain.S[2] || r.Score <= plain.Score || !hasFinding(r, "SWSIGPQ", "oci") {
			t.Errorf("%+v: a post-quantum signing key should raise the score, and say so", k)
		}
	}
	// A channel is as weak as its weakest key.
	near(t, "weakest key decides", with(sw("apt", true, asOf, Key{Alg: "lms"}, Key{Alg: "dsa"})).Score,
		with(sw("apt", true, asOf, Key{Alg: "dsa"})).Score, 0)
	// A discovered channel counts at the discovered cap.
	disc := with(sw("rel", false, asOf, Key{Alg: "dsa"}))
	capped := sw("rel", true, asOf, Key{Alg: "dsa"})
	capped.Omega = 0.3
	near(t, "discovered channel capped at 0.3", disc.Score, with(capped).Score, 1e-12)
	if !hasFinding(disc, "ROLE", "rel") {
		t.Error("no ROLE finding for a discovered channel")
	}
}

// TestMethod11IgnoresSoftwareSigning is X-03's second half: method 1.1 on a
// snapshot with the new asset kind gives the bits it gives without it.
func TestMethod11IgnoresSoftwareSigning(t *testing.T) {
	asOf := time.Date(2028, 6, 30, 0, 0, 0, 0, time.UTC)
	p := profile(t)
	for _, m := range []Method{Method09(), Method10(), Method11()} {
		s := base11(asOf)
		s.Assets = []Asset{{ID: "idp", Kind: AssetTokenSigning, Omega: 0.6, Declared: true, ObservedAt: asOf, Keys: []Key{{Alg: "rsa", Bits: 2048}}}}
		want, err := Score(s, p, m)
		if err != nil {
			t.Fatal(err)
		}
		s.Assets = append(s.Assets, sw("apt", true, asOf, Key{Alg: "dsa"}), sw("oci", false, asOf, Key{Alg: "lms"}))
		s.Endpoints[1].CDN = "cloudflare"
		got, err := Score(s, p, m)
		if err != nil {
			t.Fatal(err)
		}
		if !sameBits(got, want) {
			t.Errorf("method %s changed with software-signing assets and a CDN mark present", m.Version)
		}
		if m.Assets && !hasFinding(got, "SWSIGUNSCORED", "apt") {
			t.Errorf("method %s: no SWSIGUNSCORED finding", m.Version)
		}
		if hasFinding(got, "CDNEDGE", "") {
			t.Errorf("method %s marked a CDN edge", m.Version)
		}
	}
	// A snapshot from before Stage 7 has no "cdn" key at all.
	b, _ := json.Marshal(base11(asOf))
	var raw map[string]any
	_ = json.Unmarshal(b, &raw)
	for _, e := range raw["endpoints"].([]any) {
		if _, ok := e.(map[string]any)["cdn"]; ok {
			t.Error("an endpoint without a CDN serialises a cdn key, so older snapshots would change shape")
		}
	}
}

// TestMethod13AutoEdges: an endpoint behind a CDN is discounted as an edge
// until the origin leg has E3 evidence; a declared edge is unchanged.
func TestMethod13AutoEdges(t *testing.T) {
	asOf := time.Date(2028, 6, 30, 0, 0, 0, 0, time.UTC)
	p := profile(t)
	m := Method13()
	plain, _ := Score(base11(asOf), p, m)
	s := base11(asOf)
	s.Endpoints[0].CDN = "aws-cloudfront"
	marked, err := Score(s, p, m)
	if err != nil {
		t.Fatal(err)
	}
	if marked.Score >= plain.Score {
		t.Errorf("a hybrid endpoint behind a CDN should lose its key-exchange credit until the origin leg has evidence: %.4f >= %.4f", marked.Score, plain.Score)
	}
	if !hasFinding(marked, "CDNEDGE", "api") {
		t.Error("no CDNEDGE finding")
	}
	declared := base11(asOf)
	declared.Endpoints[0].Edge = true
	d, _ := Score(declared, p, m)
	if !sameBits(d, marked) {
		t.Error("an automatic edge should score exactly as a declared one")
	}
	if hasFinding(d, "CDNEDGE", "") {
		t.Error("a declared edge is not the graph's finding")
	}
	// Evidence for the origin leg lifts the discount.
	s.Endpoints[0].OriginLeg = E3
	lifted, _ := Score(s, p, m)
	if !sameBits(lifted, plain) || hasFinding(lifted, "CDNEDGE", "") {
		t.Error("E3 evidence for the origin leg should lift the edge discount")
	}
}
