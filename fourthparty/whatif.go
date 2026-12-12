package fourthparty

import (
	"sort"
	"strings"

	"github.com/paymanprime/rating_pqc/score"
)

// HostKey identifies one endpoint of one supplier.
type HostKey struct{ Supplier, Host string }

// HostOf is the host part of a snapshot's endpoint ID ("host:port/protocol",
// ratings.EndpointID); an ID without a port is a host already.
func HostOf(id string) string {
	h := id
	if i := strings.LastIndexByte(h, '/'); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[:i], ":") {
		h = h[:i]
	}
	return strings.ToLower(h)
}

// Behind lists the endpoints each provider's CDN edges cover, at or above minConf.
func Behind(edges []Edge, minConf float64) map[string]map[HostKey]bool {
	m := map[string]map[HostKey]bool{}
	for _, e := range edges {
		if e.Confidence < minConf || e.Category != CDN {
			continue
		}
		if m[e.Provider] == nil {
			m[e.Provider] = map[HostKey]bool{}
		}
		m[e.Provider][HostKey{e.Supplier, e.Host}] = true
	}
	return m
}

// MarkEdges records, on every endpoint of s behind a CDN, which CDN it is
// (Endpoint.CDN), so method 1.3 discounts it as an edge until the origin
// leg has evidence. With two CDNs in front the first by name is recorded;
// the discount is the same. It returns how many endpoints it marked.
func MarkEdges(s *score.Snapshot, behind map[string]map[HostKey]bool) int {
	providers := make([]string, 0, len(behind))
	for p := range behind {
		providers = append(providers, p)
	}
	sort.Strings(providers)
	n := 0
	for i := range s.Endpoints {
		e := &s.Endpoints[i]
		k := HostKey{s.ID, HostOf(e.ID)}
		for _, p := range providers {
			if behind[p][k] {
				if e.CDN == "" {
					n++
				}
				e.CDN = p
				break
			}
		}
	}
	return n
}

// Impact is what one provider's change does to one supplier's rating.
type Impact struct {
	Supplier   string  `json:"supplier"`
	Endpoints  int     `json:"endpoints"`
	Before     float64 `json:"before"`
	After      float64 `json:"after"`
	BandBefore string  `json:"band_before"`
	BandAfter  string  `json:"band_after"`
}

// Change is the key exchange a provider is imagined to switch to at its edge.
type Change string

const (
	HybridOff Change = "off" // the edge negotiates X25519 only
	HybridOn  Change = "on"  // the edge prefers X25519MLKEM768
)

// WhatIfClassical re-scores every supplier with the endpoints behind the
// provider negotiating X25519 instead of a hybrid, as if the provider turned
// hybrid key exchange off at its edge. Suppliers it does not touch are left out.
func WhatIfClassical(snaps []score.Snapshot, behind map[HostKey]bool, p *score.Profile, m score.Method) ([]Impact, error) {
	return WhatIf(snaps, behind, HybridOff, func(string) *score.Profile { return p }, m)
}

// WhatIf re-scores copies of the snapshots with every TLS endpoint behind the
// provider changed as c says, each under the profile prof gives for its
// supplier and the method m. Nothing is stored; snapshots are not changed.
// Results are ordered by change, largest fall first.
func WhatIf(snaps []score.Snapshot, behind map[HostKey]bool, c Change, prof func(supplier string) *score.Profile, m score.Method) ([]Impact, error) {
	var out []Impact
	for _, s := range snaps {
		changed := 0
		alt := s
		alt.Endpoints = append([]score.Endpoint(nil), s.Endpoints...)
		for i := range alt.Endpoints {
			e := &alt.Endpoints[i]
			if !behind[HostKey{s.ID, HostOf(e.ID)}] || e.KEX == nil || e.KEX.Protocol != "tls" {
				continue
			}
			k := *e.KEX
			switch c {
			case HybridOff:
				k.Group, k.PQSupported = "X25519", false
			case HybridOn:
				k.Group, k.PQSupported = "X25519MLKEM768", true
			}
			e.KEX = &k
			changed++
		}
		if changed == 0 {
			continue
		}
		p := prof(s.ID)
		a, err := score.Score(s, p, m)
		if err != nil {
			return nil, err
		}
		b, err := score.Score(alt, p, m)
		if err != nil {
			return nil, err
		}
		out = append(out, Impact{s.ID, changed, a.Score, b.Score, a.Band, b.Band})
	}
	sort.SliceStable(out, func(i, j int) bool {
		di, dj := out[i].After-out[i].Before, out[j].After-out[j].Before
		if di != dj {
			return di < dj
		}
		return out[i].Supplier < out[j].Supplier
	})
	return out, nil
}
