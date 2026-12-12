package fourthparty

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/score"
)

func loadRules(t testing.TB) []Rule {
	b, err := os.ReadFile("testdata/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var r []Rule
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func loadRanges(t testing.TB) *Ranges {
	rg := NewRanges()
	for f, add := range map[string]func([]byte) error{
		"testdata/aws-ip-ranges.json": rg.AddAWS,
		"testdata/gcp-cloud.json":     rg.AddGCP,
		"testdata/cloudflare-ips.txt": func(b []byte) error { return rg.AddList(b, "cloudflare", CDN) },
	} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := add(b); err != nil {
			t.Fatal(f, err)
		}
	}
	return rg
}

func TestRanges(t *testing.T) {
	rg := loadRanges(t)
	for ip, want := range map[string]string{
		"203.0.113.7":          "aws-cloudfront/cdn", // listed under AMAZON and CLOUDFRONT
		"198.51.100.9":         "aws/cloud",
		"10.20.30.4":           "aws/cloud", // the /24 (S3) inside the /16
		"10.20.99.1":           "aws/cloud",
		"2001:db8:100:4000::1": "aws-cloudfront/cdn", // the /56 inside the /48
		"2001:db8:100:1::1":    "aws/cloud",
		"192.0.2.10":           "google-cloud/cloud",
		"192.0.2.200":          "/", // outside the /25
		"172.20.1.1":           "cloudflare/cdn",
		"2001:db8:3ff:ffff::":  "cloudflare/cdn",
		"8.8.8.8":              "/",
	} {
		p, c, _ := rg.Lookup(netip.MustParseAddr(ip))
		if got := p + "/" + string(c); got != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
	}
}

func TestClassify(t *testing.T) {
	rules, rg := loadRules(t), loadRanges(t)
	ip := func(s ...string) []netip.Addr {
		var a []netip.Addr
		for _, x := range s {
			a = append(a, netip.MustParseAddr(x))
		}
		return a
	}
	cases := []struct {
		name string
		o    Observation
		want string
	}{
		{"CloudFront by name and address", Observation{Host: "www", CNAME: "d1.cloudfront.net.", IPs: ip("203.0.113.5")}, "cdn/aws-cloudfront/cname-suffix/0.95"},
		{"EC2 by address only", Observation{Host: "api", IPs: ip("198.51.100.20")}, "cloud/aws/ip-range/0.9"},
		{"Akamai by name, Cloudflare by address", Observation{Host: "shop", CNAME: "shop.edgekey.net", IPs: ip("172.17.0.9")},
			"cdn/akamai/cname-suffix+conflict/0.57 cdn/cloudflare/ip-range+conflict/0.54"},
		{"Fastly in front of an AWS address: the cloud edge is dropped", Observation{Host: "app", CNAME: "app.global.fastly.net", IPs: ip("198.51.100.30")},
			"cdn/fastly/cname-suffix/0.95"},
		{"zone, mail, CA and identity", Observation{Host: "sso", NS: []string{"ns-1.awsdns-00.com."}, MX: []string{"bank-com.mail.protection.outlook.com."},
			IssuerOrg: "DigiCert Inc", OIDCIssuer: "https://login.microsoftonline.com/tid/v2.0"},
			"dns/aws-route53/ns-suffix/0.95 email/microsoft-365/mx-suffix/0.9 ca/digicert/issuer-org/1 idp/microsoft-entra/oidc-host-suffix/0.95"},
		{"a look-alike name is not a match", Observation{Host: "x", CNAME: "evil-cloudfront.net"}, ""},
	}
	for _, c := range cases {
		var got []string
		for _, e := range Classify(c.o, rules, rg) {
			got = append(got, fmt.Sprintf("%s/%s/%s/%v", e.Category, e.Provider, e.Signal, e.Confidence))
		}
		g := strings.Join(got, " ")
		if g != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, g, c.want)
		}
	}
}

// portfolio is a synthetic buyer: 300 suppliers, their endpoints and the
// providers in front of them, in proportions of our own choosing.
func portfolio(n int) ([]Supplier, []Observation, []score.Snapshot) {
	rg := rand.New(rand.NewPCG(7, 2028))
	asOf := time.Date(2028, 6, 5, 0, 0, 0, 0, time.UTC)
	pick := func(opts []string, w []float64) string {
		x := rg.Float64()
		for i, p := range w {
			if x < p {
				return opts[i]
			}
			x -= p
		}
		return opts[len(opts)-1]
	}
	cdnName := map[string]string{"cloudflare": "x.cdn.cloudflare.net", "akamai": "x.edgekey.net", "aws-cloudfront": "d9.cloudfront.net", "fastly": "x.global.fastly.net", "azure-front-door": "x.azurefd.net"}
	var sup []Supplier
	var obs []Observation
	var snaps []score.Snapshot
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("s%03d", i)
		tier := []int{1, 2, 2, 3, 3}[rg.IntN(5)]
		sup = append(sup, Supplier{id, tier})
		cdnA := pick([]string{"cloudflare", "akamai", "aws-cloudfront", "fastly", "azure-front-door", ""}, []float64{.34, .2, .2, .08, .08, .1})
		cdnB := ""
		if rg.Float64() < 0.06 {
			cdnB = pick([]string{"cloudflare", "akamai", "fastly"}, []float64{.4, .4, .2})
		}
		ns := pick([]string{"ns-1.awsdns-00.com", "a.ns.cloudflare.com", "ns1-01.azure-dns.com", "dns1.p01.nsone.net"}, []float64{.35, .35, .2, .1})
		mx := pick([]string{"x.mail.protection.outlook.com", "aspmx.l.google.com", "mx0a.pphosted.com"}, []float64{.55, .3, .15})
		ca := pick([]string{"Let's Encrypt", "DigiCert Inc", "Google Trust Services", "Amazon", "Sectigo Limited"}, []float64{.3, .3, .15, .15, .1})
		idp := pick([]string{"https://login.microsoftonline.com/t/v2.0", "https://acme.okta.com", "https://accounts.google.com"}, []float64{.6, .3, .1})
		s := score.Snapshot{ID: id, AsOf: asOf}
		for j, k := 0, 2+rg.IntN(6); j < k; j++ {
			host := fmt.Sprintf("h%d.%s.example", j, id)
			o := Observation{Supplier: id, Host: host, Zone: id + ".example", NS: []string{ns}, MX: []string{mx}, IssuerOrg: ca}
			if j == 0 {
				o.OIDCIssuer = idp
			}
			behind := ""
			if cdnA != "" && rg.Float64() < 0.7 {
				behind = cdnA
				if cdnB != "" && rg.IntN(2) == 0 {
					behind = cdnB
				}
				o.CNAME = cdnName[behind]
			} else {
				o.IPs = []netip.Addr{netip.MustParseAddr([]string{"198.51.100.40", "192.0.2.40", "8.8.4.4"}[rg.IntN(3)])}
			}
			group := "X25519"
			if behind != "" {
				// The big CDNs offer hybrid to browsers by default.
				group = "X25519MLKEM768"
			} else if rg.Float64() < 0.3 {
				group = "X25519MLKEM768"
			}
			obs = append(obs, o)
			s.Endpoints = append(s.Endpoints, score.Endpoint{ID: host, Omega: []float64{1, 0.6, 0.3}[rg.IntN(3)], Attribution: 1, Declared: true,
				ObservedAt: asOf, BrowserFacing: behind != "", KEX: &score.KEX{Protocol: "tls", Group: group},
				Chain: []score.Key{{Alg: "ecdsa", Param: "P-256"}, {Alg: "rsa", Bits: 2048, CA: true}}})
		}
		maturity := rg.Float64() // how far along the supplier is
		for q := 0; q < 8; q++ {
			it := score.Item{ID: fmt.Sprintf("q%d", q), Dim: 3 + q%4, V: 1, Applies: true}
			if rg.Float64() < 0.4+0.6*maturity {
				r := 0.0
				if x := rg.Float64(); x < maturity {
					r = 1
				} else if x < 0.5+maturity/2 {
					r = 0.5
				}
				it.Answered, it.Rubric, it.Grade, it.DatedAt = true, r, score.Grade(2+rg.IntN(3)), asOf
			}
			s.Items = append(s.Items, it)
		}
		snaps = append(snaps, s)
	}
	return sup, obs, snaps
}

func TestPortfolio(t *testing.T) {
	rules, rg := loadRules(t), loadRanges(t)
	sup, obs, snaps := portfolio(300)
	var edges []Edge
	for _, o := range obs {
		edges = append(edges, Classify(o, rules, rg)...)
	}
	t.Logf("300 suppliers, %d endpoints, %d edges", len(obs), len(edges))
	bandsSeen := map[string]int{}
	for _, s := range snaps {
		p, _ := score.LookupProfile(score.DefaultProfile)
		m := score.Method11()
		m.B = 200
		r, _ := score.Score(s, p, m)
		bandsSeen[r.Band]++
	}
	t.Logf("bands before any change: %v", bandsSeen)
	for _, v := range Concentration(edges, sup, 0.5) {
		t.Logf("%v; %d suppliers rely on the top provider alone", v, v.SingleTop)
		sum := 0.0
		for _, s := range v.Shares {
			sum += s.Weighted
		}
		if sum < 0.999 || sum > 1.001 {
			t.Errorf("%s shares sum to %.4f", v.Category, sum)
		}
	}
	p, err := score.LookupProfile(score.DefaultProfile)
	if err != nil {
		t.Fatal(err)
	}
	m := score.Method11()
	m.B = 200
	behind := Behind(edges, 0.5)
	imp, err := WhatIfClassical(snaps, behind["cloudflare"], p, m)
	if err != nil {
		t.Fatal(err)
	}
	bands, sum, worst := 0, 0.0, 0.0
	for _, x := range imp {
		d := x.After - x.Before
		sum += d
		if d < worst {
			worst = d
		}
		if x.BandBefore != x.BandAfter {
			bands++
		}
		if d > 1e-9 {
			t.Errorf("%s improved when its CDN turned hybrid off", x.Supplier)
		}
	}
	t.Logf("what if Cloudflare turned hybrid key exchange off at its edge: %d suppliers touched, mean change %.2f, worst %.2f, %d band changes",
		len(imp), sum/float64(len(imp)), worst, bands)
	// Marking CDN-fronted endpoints as edges applies the method's edge factor
	// until the origin leg has evidence: what does detection alone change?
	// Method 1.3 reads the mark; 1.1 must not.
	m13 := score.Method13()
	m13.B = 200
	lower, bandDown, n, tot := 0, 0, 0, 0.0
	for _, s := range snaps {
		marked := s
		marked.Endpoints = append([]score.Endpoint(nil), s.Endpoints...)
		if MarkEdges(&marked, behind) == 0 {
			continue
		}
		if a, _ := score.Score(s, p, m); func() bool { c, _ := score.Score(marked, p, m); return c.Score != a.Score }() {
			t.Errorf("%s: method 1.1 read the CDN mark", s.ID)
		}
		a, _ := score.Score(s, p, m13)
		c, _ := score.Score(marked, p, m13)
		n++
		tot += c.Score - a.Score
		if c.Score < a.Score-1e-9 {
			lower++
		}
		if a.Band != c.Band {
			bandDown++
		}
	}
	t.Logf("detecting CDN edges (method 1.3): %d suppliers have one; %d score lower until origin-leg evidence (mean %.2f), %d change band", n, lower, tot/float64(n), bandDown)
	if lower == 0 || lower > n {
		t.Errorf("edge marking lowered %d of %d suppliers", lower, n)
	}
}

// TestDefaultRules: the shipped rules validate, cover every category, never
// match a look-alike, and match Route 53's numbered servers by pattern.
func TestDefaultRules(t *testing.T) {
	rs, err := DefaultRules()
	if err != nil {
		t.Fatal(err)
	}
	cats := map[Category]bool{}
	for _, r := range rs {
		cats[r.Category] = true
	}
	for _, c := range Categories {
		if !cats[c] {
			t.Errorf("no rule for %s", c)
		}
	}
	got := func(o Observation) string {
		var s []string
		for _, e := range Classify(o, rs, nil) {
			s = append(s, string(e.Category)+"/"+e.Provider)
		}
		return strings.Join(s, " ")
	}
	for _, c := range []struct {
		o    Observation
		want string
	}{
		{Observation{Host: "z", NS: []string{"ns-1536.awsdns-00.co.uk"}}, "dns/aws-route53"},
		{Observation{Host: "z", NS: []string{"ns-77.awsdns-09.com."}}, "dns/aws-route53"},
		{Observation{Host: "z", NS: []string{"ns-77.notawsdns-09.com"}}, ""},
		{Observation{Host: "x", Chain: []string{"x.evil-cloudfront.net"}}, ""},
		{Observation{Host: "x", Chain: []string{"cloudfront.net.attacker.example"}}, ""},
		{Observation{Host: "x", Chain: []string{"a.b.edgekey.net", "e1.a.akamaiedge.net"}}, "cdn/akamai"},
		{Observation{Host: "z", MX: []string{"acme-com.mail.protection.outlook.com"}}, "email/microsoft-365"},
		{Observation{Host: "s", OIDCIssuer: "https://acme.okta.com/oauth2/default"}, "idp/okta"},
		{Observation{Host: "s", OIDCIssuer: "https://okta.com.attacker.example"}, ""},
	} {
		if g := got(c.o); g != c.want {
			t.Errorf("%+v: %q, want %q", c.o, g, c.want)
		}
	}
	for _, bad := range []Rule{{Signal: "txt", Match: "x", Provider: "p", Category: CDN, Confidence: 1},
		{Signal: "cname-suffix", Match: "x", Provider: "p", Category: "hosting", Confidence: 1},
		{Signal: "cname-suffix", Match: "x", Provider: "p", Category: CDN, Confidence: 1.5},
		{Signal: "cname-suffix", Match: "", Provider: "p", Category: CDN, Confidence: 1}} {
		if ValidateRules([]Rule{bad}) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if ValidateRules(append(rs, rs[0])) == nil {
		t.Error("accepted a rule listed twice")
	}
	ps, err := Providers()
	if err != nil {
		t.Fatal(err)
	}
	if ps["cloudflare"].OriginLeg != "preferred" || ps["aws-cloudfront"].OriginLeg != "unknown" {
		t.Errorf("provider facts: %+v", ps)
	}
}

// TestCompareRanges: a refresh's diff names what each provider added and removed.
func TestCompareRanges(t *testing.T) {
	a := NewRanges()
	_ = a.AddList([]byte("192.0.2.0/24\n198.51.100.0/24\n"), "cloudflare", CDN)
	b := NewRanges()
	_ = b.AddList([]byte("192.0.2.0/24\n203.0.113.0/24\n"), "cloudflare", CDN)
	_ = b.AddFastly([]byte(`{"addresses":["151.101.0.0/16"],"ipv6_addresses":["2a04:4e40::/32"]}`))
	d := Compare(a.List(), b.List())
	if len(d) != 2 || d[0].Provider != "cloudflare" || len(d[0].Added) != 1 || d[0].Added[0].String() != "203.0.113.0/24" ||
		len(d[0].Removed) != 1 || d[1].Provider != "fastly" || len(d[1].Added) != 2 {
		t.Fatalf("%+v", d)
	}
	if r := FromList(b.List()); r.Len() != b.Len() || len(r.List()) != 4 {
		t.Fatal("a stored table does not round-trip")
	}
	if p, c, ok := FromList(b.List()).Lookup(netip.MustParseAddr("151.101.1.1")); !ok || p != "fastly" || c != CDN {
		t.Fatal("fastly range not found")
	}
}
