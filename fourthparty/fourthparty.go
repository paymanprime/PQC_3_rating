// Package fourthparty infers the providers a supplier's public endpoints
// depend on (CDN, cloud, DNS, email, certificate authority, identity
// provider), aggregates them over a buyer's portfolio into concentration
// views, and asks what a provider's change would do to the buyer's ratings.
//
// Every edge carries the signal it came from and a confidence, because a
// buyer will act on these views and a regulator may read them: an inferred
// dependency is not a contract, and the views say so.
package fourthparty

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
)

type Category string

const (
	CDN   Category = "cdn"
	Cloud Category = "cloud"
	DNS   Category = "dns"
	Email Category = "email"
	CA    Category = "ca"
	IdP   Category = "idp"
)

// Rule maps one kind of signal to a provider.
type Rule struct {
	Signal     string   `json:"signal"` // cname-suffix, ns-suffix, mx-suffix, issuer-org, oidc-host-suffix
	Match      string   `json:"match"`
	Provider   string   `json:"provider"`
	Category   Category `json:"category"`
	Confidence float64  `json:"confidence"`
}

type rangeEntry struct {
	provider string
	category Category
	service  string
}

// Range is one published prefix, as stored (reference data "provider_ranges").
type Range struct {
	Prefix   netip.Prefix `json:"prefix"`
	Provider string       `json:"provider"`
	Category Category     `json:"category"`
	Service  string       `json:"service,omitempty"`
}

// Ranges is a longest-prefix-match table built from the providers' own
// published address lists.
type Ranges struct {
	byLen map[int]map[netip.Prefix][]rangeEntry
	n     int
}

func NewRanges() *Ranges { return &Ranges{byLen: map[int]map[netip.Prefix][]rangeEntry{}} }

// FromList builds a table from stored ranges.
func FromList(rs []Range) *Ranges {
	r := NewRanges()
	for _, x := range rs {
		r.add(x.Prefix, rangeEntry{x.Provider, x.Category, x.Service})
	}
	return r
}

// List is the table as stored, in a stable order (provider, prefix).
func (r *Ranges) List() []Range {
	var out []Range
	for _, m := range r.byLen {
		for p, es := range m {
			for _, e := range es {
				out = append(out, Range{p, e.provider, e.category, e.service})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
			return c < 0
		}
		if a.Prefix.Bits() != b.Prefix.Bits() {
			return a.Prefix.Bits() < b.Prefix.Bits()
		}
		return a.Service < b.Service
	})
	return out
}

// Len is the number of entries.
func (r *Ranges) Len() int { return r.n }

func (r *Ranges) add(p netip.Prefix, e rangeEntry) {
	p = p.Masked()
	m := r.byLen[p.Bits()]
	if m == nil {
		m = map[netip.Prefix][]rangeEntry{}
		r.byLen[p.Bits()] = m
	}
	for _, x := range m[p] {
		if x == e {
			return
		}
	}
	m[p] = append(m[p], e)
	r.n++
}

// AddFastly reads Fastly's public-ip-list.
func (r *Ranges) AddFastly(b []byte) error {
	var f struct {
		V4 []string `json:"addresses"`
		V6 []string `json:"ipv6_addresses"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	if len(f.V4)+len(f.V6) == 0 {
		return fmt.Errorf("fastly: no addresses")
	}
	for _, s := range append(f.V4, f.V6...) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return err
		}
		r.add(p, rangeEntry{"fastly", CDN, ""})
	}
	return nil
}

// Diff is what changed in a provider's list between two copies: logged with
// each refresh, so a reclassification can be explained.
type Diff struct {
	Provider string         `json:"provider"`
	Added    []netip.Prefix `json:"added,omitempty"`
	Removed  []netip.Prefix `json:"removed,omitempty"`
}

// Compare lists, per provider, the prefixes added and removed from old to new.
func Compare(old, new []Range) []Diff {
	key := func(x Range) string { return x.Provider + " " + x.Prefix.String() + " " + string(x.Category) }
	o, n := map[string]Range{}, map[string]Range{}
	for _, x := range old {
		o[key(x)] = x
	}
	for _, x := range new {
		n[key(x)] = x
	}
	by := map[string]*Diff{}
	get := func(p string) *Diff {
		if by[p] == nil {
			by[p] = &Diff{Provider: p}
		}
		return by[p]
	}
	for k, x := range n {
		if _, ok := o[k]; !ok {
			d := get(x.Provider)
			d.Added = append(d.Added, x.Prefix)
		}
	}
	for k, x := range o {
		if _, ok := n[k]; !ok {
			d := get(x.Provider)
			d.Removed = append(d.Removed, x.Prefix)
		}
	}
	var out []Diff
	for _, d := range by {
		sortPrefixes(d.Added)
		sortPrefixes(d.Removed)
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Provider < out[j].Provider })
	return out
}

func sortPrefixes(ps []netip.Prefix) {
	sort.Slice(ps, func(i, j int) bool {
		if c := ps[i].Addr().Compare(ps[j].Addr()); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
}

// AddAWS reads AWS's ip-ranges.json. A prefix listed for CLOUDFRONT is a CDN
// edge; every other AWS prefix is cloud. AMAZON lists every prefix again.
func (r *Ranges) AddAWS(b []byte) error {
	var f struct {
		Prefixes []struct {
			IP      string `json:"ip_prefix"`
			Service string `json:"service"`
		} `json:"prefixes"`
		V6 []struct {
			IP      string `json:"ipv6_prefix"`
			Service string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	add := func(s, svc string) error {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return err
		}
		if svc == "CLOUDFRONT" || svc == "CLOUDFRONT_ORIGIN_FACING" {
			r.add(p, rangeEntry{"aws-cloudfront", CDN, svc})
		} else {
			r.add(p, rangeEntry{"aws", Cloud, svc})
		}
		return nil
	}
	for _, x := range f.Prefixes {
		if err := add(x.IP, x.Service); err != nil {
			return err
		}
	}
	for _, x := range f.V6 {
		if err := add(x.IP, x.Service); err != nil {
			return err
		}
	}
	return nil
}

// AddGCP reads Google Cloud's cloud.json.
func (r *Ranges) AddGCP(b []byte) error {
	var f struct {
		Prefixes []struct {
			V4      string `json:"ipv4Prefix"`
			V6      string `json:"ipv6Prefix"`
			Service string `json:"service"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	for _, x := range f.Prefixes {
		s := x.V4
		if s == "" {
			s = x.V6
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return err
		}
		r.add(p, rangeEntry{"google-cloud", Cloud, x.Service})
	}
	return nil
}

// AddList reads a plain list of prefixes, one a line (Cloudflare publishes these).
func (r *Ranges) AddList(b []byte, provider string, cat Category) error {
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		p, err := netip.ParsePrefix(l)
		if err != nil {
			return err
		}
		r.add(p, rangeEntry{provider, cat, ""})
	}
	return nil
}

// Lookup returns the entries of the longest prefix containing a; at that
// length a CDN entry wins over a cloud one.
func (r *Ranges) Lookup(a netip.Addr) (provider string, cat Category, ok bool) {
	for bits := a.BitLen(); bits >= 0; bits-- {
		m := r.byLen[bits]
		if m == nil {
			continue
		}
		p, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		if es, found := m[p]; found {
			best := es[0]
			for _, e := range es {
				if e.category == CDN {
					best = e
				}
			}
			return best.provider, best.category, true
		}
	}
	return "", "", false
}

// Observation is what the probes recorded for one endpoint of a supplier, or
// (NS and MX only) for one of its zones.
type Observation struct {
	Supplier   string
	Host       string
	Zone       string   // the supplier's registered domain the host is in
	CNAME      string   // final canonical name, if any
	Chain      []string // every CNAME hop, first to last
	IPs        []netip.Addr
	NS, MX     []string // for the zone
	IssuerOrg  string   // leaf certificate issuer's organisation
	OIDCIssuer string   // for identity endpoints
}

// Edge is one inferred dependency: the supplier's endpoint (or zone) Host
// relies on Provider in Category, as Signal shows, with Evidence the value
// that matched. A Signal ending in "+conflict" had a rival in its category.
type Edge struct {
	Supplier   string   `json:"supplier,omitempty"`
	Host       string   `json:"host"`
	Provider   string   `json:"provider"`
	Category   Category `json:"category"`
	Signal     string   `json:"signal"`
	Evidence   string   `json:"evidence"`
	Confidence float64  `json:"confidence"`
}

// Conflict reports an edge kept beside a rival in its category.
func (e Edge) Conflict() bool { return strings.HasSuffix(e.Signal, "+conflict") }

// MinConfidence is the confidence an edge needs to count in the views, in
// the what-if, and for method 1.3's automatic edges.
const MinConfidence = 0.5

// hasSuffix reports whether name is suffix or under it, comparing whole
// labels from the right, so a look-alike such as evil-cloudfront.net never
// matches cloudfront.net. A pattern label ending in "*" matches any label
// that begins with the rest of it: "awsdns-*.com" covers Route 53's
// numbered name-server domains.
func hasSuffix(name, suffix string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	suffix = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(suffix), "."), ".")
	if name == "" || suffix == "" {
		return false
	}
	nl, sl := strings.Split(name, "."), strings.Split(suffix, ".")
	if len(sl) > len(nl) {
		return false
	}
	for i := 1; i <= len(sl); i++ {
		p, l := sl[len(sl)-i], nl[len(nl)-i]
		if strings.HasSuffix(p, "*") {
			if !strings.HasPrefix(l, strings.TrimSuffix(p, "*")) {
				return false
			}
			continue
		}
		if p != l {
			return false
		}
	}
	return true
}

// Classify turns one observation into edges. Two signals naming different
// providers in one category are both kept, each at reduced confidence and
// flagged, because multi-CDN set-ups exist and a guess would hide them.
func Classify(o Observation, rules []Rule, rg *Ranges) []Edge {
	var es []Edge
	add := func(p string, c Category, sig, ev string, conf float64) {
		es = append(es, Edge{o.Supplier, o.Host, p, c, sig, ev, conf})
	}
	for _, r := range rules {
		switch r.Signal {
		case "cname-suffix":
			hops := o.Chain
			if len(hops) == 0 && o.CNAME != "" {
				hops = []string{o.CNAME}
			}
			for _, h := range hops {
				if hasSuffix(h, r.Match) {
					add(r.Provider, r.Category, r.Signal, h, r.Confidence)
					break
				}
			}
		case "ns-suffix":
			for _, n := range o.NS {
				if hasSuffix(n, r.Match) {
					add(r.Provider, r.Category, r.Signal, n, r.Confidence)
					break
				}
			}
		case "mx-suffix":
			for _, n := range o.MX {
				if hasSuffix(n, r.Match) {
					add(r.Provider, r.Category, r.Signal, n, r.Confidence)
					break
				}
			}
		case "issuer-org":
			if o.IssuerOrg != "" && strings.EqualFold(o.IssuerOrg, r.Match) {
				add(r.Provider, r.Category, r.Signal, o.IssuerOrg, r.Confidence)
			}
		case "oidc-host-suffix":
			if o.OIDCIssuer != "" {
				h := strings.TrimPrefix(strings.TrimPrefix(o.OIDCIssuer, "https://"), "http://")
				h, _, _ = strings.Cut(h, "/")
				if hasSuffix(h, r.Match) {
					add(r.Provider, r.Category, r.Signal, o.OIDCIssuer, r.Confidence)
				}
			}
		}
	}
	if rg != nil {
		for _, ip := range o.IPs {
			if p, c, ok := rg.Lookup(ip); ok {
				add(p, c, "ip-range", ip.String(), 0.9)
				break
			}
		}
	}
	// One edge per provider and category, at the highest confidence.
	best := map[string]int{}
	var out []Edge
	for _, e := range es {
		k := string(e.Category) + "/" + e.Provider
		if i, ok := best[k]; ok {
			if e.Confidence > out[i].Confidence {
				out[i] = e
			}
			continue
		}
		best[k] = len(out)
		out = append(out, e)
	}
	// Different providers in one category: keep both, flag both.
	per := map[Category]int{}
	for _, e := range out {
		per[e.Category]++
	}
	for i := range out {
		if per[out[i].Category] > 1 {
			out[i].Confidence = math.Round(out[i].Confidence*0.6*100) / 100
			out[i].Signal += "+conflict"
		}
	}
	// An endpoint behind a CDN: the cloud edge from its address is the
	// CDN's own network, not the supplier's hosting.
	if per[CDN] > 0 {
		k := out[:0]
		for _, e := range out {
			if !(e.Category == Cloud && e.Signal == "ip-range") {
				k = append(k, e)
			}
		}
		out = k
	}
	return out
}

// Supplier is a member of a buyer's portfolio. Tier 1 is critical.
type Supplier struct {
	ID   string
	Tier int
}

var tierWeight = map[int]float64{1: 3, 2: 2, 3: 1}

// Share is one provider's weighted share of a category in a portfolio.
type Share struct {
	Provider  string
	Suppliers int
	Weighted  float64 // share of tier weight, 0..1
	Critical  int     // tier-1 suppliers depending on it
}

type View struct {
	Category  Category
	Covered   int     // suppliers with at least one edge in the category
	Shares    []Share // largest first
	HHI       float64 // sum of squared weighted shares x 10,000
	SingleTop int     // suppliers whose only provider in the category is the top one
}

// Concentration builds one view per category. A supplier using two
// providers in a category counts half to each, so shares sum to one.
func Concentration(edges []Edge, sup []Supplier, minConf float64) []View {
	tier := map[string]int{}
	for _, s := range sup {
		tier[s.ID] = s.Tier
	}
	use := map[Category]map[string]map[string]bool{} // category -> supplier -> providers
	for _, e := range edges {
		if e.Confidence < minConf {
			continue
		}
		if use[e.Category] == nil {
			use[e.Category] = map[string]map[string]bool{}
		}
		if use[e.Category][e.Supplier] == nil {
			use[e.Category][e.Supplier] = map[string]bool{}
		}
		use[e.Category][e.Supplier][e.Provider] = true
	}
	var views []View
	for _, c := range []Category{CDN, Cloud, DNS, Email, CA, IdP} {
		m := use[c]
		if len(m) == 0 {
			continue
		}
		agg := map[string]*Share{}
		total := 0.0
		for s, ps := range m {
			w := tierWeight[tier[s]]
			if w == 0 {
				w = 1
			}
			total += w
			for p := range ps {
				sh := agg[p]
				if sh == nil {
					sh = &Share{Provider: p}
					agg[p] = sh
				}
				sh.Suppliers++
				sh.Weighted += w / float64(len(ps))
				if tier[s] == 1 {
					sh.Critical++
				}
			}
		}
		v := View{Category: c, Covered: len(m)}
		for _, sh := range agg {
			sh.Weighted /= total
			v.Shares = append(v.Shares, *sh)
			v.HHI += sh.Weighted * sh.Weighted * 10000
		}
		sort.Slice(v.Shares, func(i, j int) bool {
			if v.Shares[i].Weighted != v.Shares[j].Weighted {
				return v.Shares[i].Weighted > v.Shares[j].Weighted
			}
			return v.Shares[i].Provider < v.Shares[j].Provider
		})
		top := v.Shares[0].Provider
		for _, ps := range m {
			if len(ps) == 1 && ps[top] {
				v.SingleTop++
			}
		}
		v.HHI = math.Round(v.HHI)
		views = append(views, v)
	}
	return views
}

func (v View) String() string {
	s := fmt.Sprintf("%-5s covered %3d, HHI %5.0f, top", v.Category, v.Covered, v.HHI)
	for i, sh := range v.Shares {
		if i == 3 {
			break
		}
		s += fmt.Sprintf(" %s %.0f%%", sh.Provider, sh.Weighted*100)
	}
	return s
}
