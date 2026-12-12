package graph

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/fourthparty"
	"github.com/paymanprime/rating_pqc/ratings"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

const (
	tA  = "7e000000-0000-4000-8000-00000000000a"
	tB  = "7e000000-0000-4000-8000-00000000000b"
	sp1 = "50000000-0000-4000-8000-000000000001"
	sp2 = "50000000-0000-4000-8000-000000000002"
)

func testRanges(t *testing.T) *fourthparty.Ranges {
	rg := fourthparty.NewRanges()
	for f, add := range map[string]func([]byte) error{
		"../testdata/aws-ip-ranges.json": rg.AddAWS,
		"../testdata/gcp-cloud.json":     rg.AddGCP,
		"../testdata/cloudflare-ips.txt": func(b []byte) error { return rg.AddList(b, "cloudflare", fourthparty.CDN) },
	} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := add(b); err != nil {
			t.Fatal(err)
		}
	}
	return rg
}

func seed(t *testing.T, su *sql.DB) {
	t.Helper()
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'A'), ($2, 'B')`, tA, tB)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll', 's1.example'), ($2, 'Files', 's2.example')`, sp1, sp2)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $3, 1), ($1, $4, 3), ($2, $4, 2)`, tA, tB, sp1, sp2)
	for _, e := range []struct{ sup, tenant, host string }{
		{sp1, "", "www.s1.example"}, {sp1, "", "api.s1.example"}, {sp2, tA, "portal.s2.example"}, {sp2, tB, "secret.s2.example"},
	} {
		src, attr := "discovered", "own"
		if e.tenant != "" {
			src, attr = "buyer", "declared"
		}
		x(`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, source, attribution) VALUES ($1, NULLIF($2, '')::uuid, $3, 443, 'tls', $4, $5)`,
			e.sup, e.tenant, e.host, src, attr)
	}
	x(`INSERT INTO pqr.idp (supplier_id, kind, url, source) VALUES ($1, 'oidc', 'https://login.microsoftonline.com/tid/v2.0', 'discovered')`, sp1)
	fp := map[string]string{
		"www.s1.example":    `{"host":"www.s1.example","chain":["d1.cloudfront.net"],"v4":["203.0.113.5"]}`,
		"api.s1.example":    `{"host":"api.s1.example","chain":["api.s1.example.edgekey.net"],"v4":["172.17.0.9"]}`,
		"portal.s2.example": `{"host":"portal.s2.example","v4":["198.51.100.20"]}`,
		"secret.s2.example": `{"host":"secret.s2.example","chain":["x.global.fastly.net"],"v4":["198.51.100.30"]}`,
		"s1.example":        `{"host":"s1.example","zone":true,"ns":["ns-1.awsdns-00.com"],"mx":["s1-example.mail.protection.outlook.com"]}`,
	}
	for h, d := range fp {
		x(`INSERT INTO pqr.target (host, port, protocol) VALUES ($1, 0, 'fp')`, h)
		x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, detail)
			SELECT id, 'us-east-1', 'FP', now() - interval '1 hour', 'ok', jsonb_build_object('summary', 'DNS', 'facts', jsonb_build_object('fp', $2::jsonb))
			FROM pqr.target WHERE host = $1 AND protocol = 'fp'`, h, d)
	}
	// The TLS state of www, with its issuer and a hybrid handshake.
	x(`INSERT INTO pqr.target (host, port, protocol) VALUES ('www.s1.example', 443, 'tls'), ('api.s1.example', 443, 'tls')`)
	x(`INSERT INTO pqr.observation_state (target_id, majority, class, confirmed_at, observed_at)
		SELECT id, '{"class":"tls|hybrid:X25519MLKEM768|ecdsa P-256>rsa 2048","summary":"x","kex":{"protocol":"tls","group":"X25519MLKEM768"},
		  "chain":[{"alg":"ecdsa","param":"P-256"},{"alg":"rsa","bits":2048,"ca":true}],"facts":{"issuer_org":"DigiCert Inc"}}',
		  'tls|hybrid', now() - interval '2 hours', now() - interval '2 hours' FROM pqr.target WHERE protocol = 'tls'`)
}

// TestGraph: classification into edges with conflicts and the CDN-in-front
// rule; re-classification on a new version; rescoring when a host's CDN
// changes; a buyer's portfolio, views, register export and what-if, never
// with another buyer's declared endpoints.
func TestGraph(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	seed(t, su)
	ctx := context.Background()
	rg := testRanges(t)
	rules, err := fourthparty.DefaultRules()
	if err != nil {
		t.Fatal(err)
	}
	c := &Classifier{DB: app, Rules: rules, Ranges: func(context.Context) (*fourthparty.Ranges, string, error) { return rg, "sha-1", nil }}
	st, err := c.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Hosts != 4 || st.Zones != 1 || st.IdPs != 1 || st.Changed != 3 || st.Rescored != 2 {
		t.Errorf("first run: %+v", st)
	}
	edges := map[string]string{}
	rs, err := su.Query(`SELECT subject || '/' || kind || '/' || category || '/' || provider, signal || ' ' || confidence::text FROM pqr.fp_edge ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	for rs.Next() {
		var k, v string
		_ = rs.Scan(&k, &v)
		edges[k] = v
	}
	rs.Close()
	for k, v := range map[string]string{
		"www.s1.example/host/cdn/aws-cloudfront":            "cname-suffix 0.950",
		"www.s1.example/host/ca/digicert":                   "issuer-org 1.000",
		"api.s1.example/host/cdn/akamai":                    "cname-suffix+conflict 0.570",
		"api.s1.example/host/cdn/cloudflare":                "ip-range+conflict 0.540",
		"portal.s2.example/host/cloud/aws":                  "ip-range 0.900",
		"secret.s2.example/host/cdn/fastly":                 "cname-suffix 0.950",
		"s1.example/zone/dns/aws-route53":                   "ns-suffix 0.950",
		"s1.example/zone/email/microsoft-365":               "mx-suffix 0.900",
		"login.microsoftonline.com/idp/idp/microsoft-entra": "oidc-host-suffix 0.950",
	} {
		if edges[k] != v {
			t.Errorf("%s: %q, want %q", k, edges[k], v)
		}
	}
	if _, ok := edges["secret.s2.example/host/cloud/aws"]; ok {
		t.Error("a cloud edge from a CDN's address was kept")
	}
	if len(edges) != 10 {
		t.Errorf("%d edges: %v", len(edges), edges)
	}
	var jobs int
	_ = su.QueryRow(`SELECT count(*) FROM job WHERE kind = $1`, ratings.KindRescoreSupplier).Scan(&jobs)
	if jobs != 2 {
		t.Errorf("%d re-score jobs, want 2 (S1 and S2)", jobs)
	}
	// Nothing new: nothing classified.
	if st, err := c.Run(ctx); err != nil || st.Hosts+st.Zones+st.IdPs != 0 {
		t.Fatalf("second run: %+v %v", st, err)
	}
	// New address lists: everything again; no CDN changed, so no re-score.
	c.Ranges = func(context.Context) (*fourthparty.Ranges, string, error) { return rg, "sha-2", nil }
	if st, err := c.Run(ctx); err != nil || st.Hosts != 4 || st.Zones != 1 || st.IdPs != 1 || st.Changed != 0 {
		t.Fatalf("new version: %+v %v", st, err)
	}
	// A newer observation of one host: only it.
	if _, err := su.Exec(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, detail)
		SELECT id, 'eu-central-1', 'FP', now(), 'ok', '{"facts":{"fp":{"host":"portal.s2.example","chain":["portal.azurefd.net"],"v4":["198.51.100.20"]}}}'
		FROM pqr.target WHERE host = 'portal.s2.example' AND protocol = 'fp'`); err != nil {
		t.Fatal(err)
	}
	if st, err := c.Run(ctx); err != nil || st.Hosts != 1 || st.Changed != 1 || st.Rescored != 1 {
		t.Fatalf("one host changed: %+v %v", st, err)
	}

	// A's portfolio: its suppliers, its declared host, never B's.
	var sups []Supplier
	var es []Edge
	if err := tenancy.Tx(ctx, app, tenancy.ForTenant(tA), func(tx *sql.Tx) error {
		var err error
		sups, es, err = Portfolio(ctx, tx, tA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(sups) != 2 {
		t.Fatalf("A's suppliers: %+v", sups)
	}
	for _, e := range es {
		if e.Host == "secret.s2.example" {
			t.Fatal("A sees B's declared endpoint's edges")
		}
	}
	if len(es) != 9 { // all but B's Fastly edge
		t.Errorf("A sees %d edges: %+v", len(es), es)
	}
	views := Views(sups, es)
	for _, v := range views {
		sum := 0.0
		for _, s := range v.Shares {
			sum += s.Weighted
		}
		if sum < 0.999 || sum > 1.001 {
			t.Errorf("%s shares sum to %.4f", v.Category, sum)
		}
		// S1 (tier 1, weight 3) behind CloudFront, and Akamai and Cloudflare
		// in conflict, a third each; S2 (tier 3) behind Azure Front Door.
		if v.Category == fourthparty.CDN && (v.Covered != 2 || len(v.Shares) != 4 || v.SingleTop != 0 || v.HHI != 2500) {
			t.Errorf("CDN view: %+v", v)
		}
	}
	var csv bytes.Buffer
	facts, _ := fourthparty.Providers()
	if err := WriteRegister(&csv, sups, es, facts); err != nil {
		t.Fatal(err)
	}
	out := csv.String()
	if !strings.HasPrefix(out, "# Draft for the register") || !strings.Contains(out, "Payroll,s1.example,1,aws-cloudfront,Amazon CloudFront,CDN,2,cname-suffix") ||
		!strings.Contains(out, "true") || strings.Contains(out, "secret") {
		t.Errorf("register export:\n%s", out)
	}
	// B sees its own declared host and not A's.
	if err := tenancy.Tx(ctx, app, tenancy.ForTenant(tB), func(tx *sql.Tx) error {
		_, es, err := Portfolio(ctx, tx, tB)
		for _, e := range es {
			if e.Host == "portal.s2.example" {
				t.Error("B sees A's declared endpoint's edges")
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// What-if: rate S1 under method 1.3 (its endpoints behind CDNs are
	// edges), then imagine CloudFront turning hybrid off.
	m := score.Method13()
	m.B = 200
	d := &ratings.Deps{DB: app, Method: &m}
	var res *ratings.Result
	if err := tenancy.Tx(ctx, app, tenancy.ForTenant(tA), func(tx *sql.Tx) error {
		var err error
		res, err = ratings.Rate(ctx, tx, d, tA, sp1, time.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cdnEdges := 0
	for _, f := range res.Rating.Findings {
		if f.Code == "CDNEDGE" {
			cdnEdges++
		}
	}
	if cdnEdges != 2 {
		t.Errorf("method 1.3 marked %d endpoints as CDN edges, want 2: %+v", cdnEdges, res.Rating.Findings)
	}
	if err := tenancy.Tx(ctx, app, tenancy.ForTenant(tA), func(tx *sql.Tx) error {
		off, err := WhatIf(ctx, tx, tA, "aws-cloudfront", fourthparty.HybridOff)
		if err != nil {
			return err
		}
		if off.Behind != 1 || len(off.Impacts) != 1 || off.Impacts[0].After > off.Impacts[0].Before || off.Rose != 0 {
			t.Errorf("CloudFront off: %+v", off)
		}
		if b := off.Impacts[0].Before; b != res.Rating.Score {
			t.Errorf("the before is not the stored rating: %v vs %v", b, res.Rating.Score)
		}
		on, err := WhatIf(ctx, tx, tA, "aws-cloudfront", fourthparty.HybridOn)
		if err != nil {
			return err
		}
		if len(on.Impacts) != 1 || on.Fell != 0 {
			t.Errorf("CloudFront on: %+v", on)
		}
		none, err := WhatIf(ctx, tx, tA, "fastly", fourthparty.HybridOff)
		if err != nil {
			return err
		}
		if none.Behind != 0 {
			t.Errorf("A sees suppliers behind B's Fastly endpoint: %+v", none)
		}
		_, err = WhatIf(ctx, tx, tA, "aws-cloudfront", "sideways")
		if err == nil {
			t.Error("an unknown change was accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
