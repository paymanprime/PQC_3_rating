package fourthparty

import (
	"context"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/discovery/dnsq"
)

// TestDNSLab resolves real names through BIND (lab/fourthparty/setup.sh)
// with the collector the probe hosts run, and classifies them. Set
// PQR_FPLAB=127.0.0.1:5311; PQR_REQUIRE_FPLAB makes a missing lab a failure (CI).
func TestDNSLab(t *testing.T) {
	addr := os.Getenv("PQR_FPLAB")
	if addr == "" {
		if os.Getenv("PQR_REQUIRE_FPLAB") != "" {
			t.Fatal("PQR_REQUIRE_FPLAB is set but PQR_FPLAB is not")
		}
		t.Skip("set PQR_FPLAB=127.0.0.1:5311 after running lab/fourthparty/setup.sh")
	}
	r := &dnsq.Client{Server: addr, Timeout: 2 * time.Second}
	rules := loadRules(t)
	rg := loadRanges(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	zone, err := Collect(ctx, r, "supplier-one.test", true)
	if err != nil {
		t.Fatal(err)
	}
	zo := zone.Observation("s1")
	want := map[string]string{
		"www.supplier-one.test":    "cdn/lab-cdn-a",
		"api.supplier-one.test":    "cdn/lab-cdn-b",
		"sso.supplier-one.test":    "cloud/google-cloud",
		"legacy.supplier-one.test": "cdn/lab-cdn-a",                                 // two CNAMEs deep
		"deep.supplier-one.test":   "cdn/lab-cdn-a+conflict cdn/lab-cdn-b+conflict", // a chain through two CDNs
	}
	for host, w := range want {
		d, err := Collect(ctx, r, host, false)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		var got []string
		for _, e := range Classify(d.Observation("s1"), rules, rg) {
			g := string(e.Category) + "/" + e.Provider
			if e.Conflict() {
				g += "+conflict"
			}
			got = append(got, g)
		}
		sort.Strings(got)
		t.Logf("%-25s chain %v v4 %v v6 %v -> %v", host, d.Chain, d.V4, d.V6, got)
		if strings.Join(got, " ") != w {
			t.Errorf("%s: got %v, want %s", host, got, w)
		}
	}
	var got []string
	for _, e := range Classify(zo, rules, rg) {
		got = append(got, string(e.Category)+"/"+e.Provider)
	}
	sort.Strings(got)
	t.Logf("zone supplier-one.test ns %v mx %v -> %v", zone.NS, zone.MX, got)
	if strings.Join(got, " ") != "dns/lab-dns-x email/lab-mail-y" {
		t.Errorf("zone: got %v", got)
	}
	if d, err := Collect(ctx, r, "missing.supplier-one.test", false); err != nil || !d.NX {
		t.Errorf("a missing name: %+v %v", d, err)
	}
}
