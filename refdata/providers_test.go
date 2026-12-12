package refdata

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/fourthparty"
)

// TestProviderRanges: the lists load into one table; a refresh logs what
// each provider added and removed; a list that loses half its prefixes is
// refused and the copy in force stays.
func TestProviderRanges(t *testing.T) {
	ctx := context.Background()
	store := DirStore{t.TempDir()}
	f := &fakeFetcher{pages: map[string][]byte{}, fail: map[string]bool{}}
	set := func(aws, cf4 string) {
		f.pages[ProviderURLs[0].URL] = []byte(`{"prefixes":[` + aws + `],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8:100::/48","service":"AMAZON"}]}`)
		f.pages[ProviderURLs[1].URL] = []byte(`{"prefixes":[{"ipv4Prefix":"192.0.2.0/25","service":"Google Cloud"}]}`)
		f.pages[ProviderURLs[2].URL] = []byte(cf4)
		f.pages[ProviderURLs[3].URL] = []byte("2001:db8:300::/40\n")
		f.pages[ProviderURLs[4].URL] = []byte(`{"addresses":["151.101.0.0/16"],"ipv6_addresses":[]}`)
	}
	set(`{"ip_prefix":"203.0.113.0/24","service":"AMAZON"},{"ip_prefix":"203.0.113.0/24","service":"CLOUDFRONT"},{"ip_prefix":"198.51.100.0/24","service":"EC2"}`,
		"172.16.0.0/12\n10.9.0.0/16\n")
	r := &Runner{Store: store, Fetch: f}
	snap, err := r.Run(ctx, ProviderRanges{})
	if err != nil || snap.Status != StatusOK {
		t.Fatalf("first run: %v %+v", err, snap)
	}
	rg, sha, err := LoadProviderRanges(ctx, store)
	if err != nil || sha != snap.RawSHA256 {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"203.0.113.9": "aws-cloudfront/cdn", "198.51.100.1": "aws/cloud", "172.17.0.1": "cloudflare/cdn",
		"192.0.2.3": "google-cloud/cloud", "151.101.9.9": "fastly/cdn", "2001:db8:100::1": "aws/cloud"} {
		p, c, _ := rg.Lookup(netip.MustParseAddr(ip))
		if p+"/"+string(c) != want {
			t.Errorf("%s: %s/%s, want %s", ip, p, c, want)
		}
	}
	// A refresh: Cloudflare adds one range and drops one; the diff says so.
	set(`{"ip_prefix":"203.0.113.0/24","service":"CLOUDFRONT"},{"ip_prefix":"198.51.100.0/24","service":"EC2"}`, "172.16.0.0/12\n10.10.0.0/16\n")
	snap, err = r.Run(ctx, ProviderRanges{})
	if err != nil {
		t.Fatal(err)
	}
	diff, _ := snap.Detail["diff"].([]fourthparty.Diff)
	var got []string
	for _, d := range diff {
		for _, p := range d.Added {
			got = append(got, d.Provider+" +"+p.String())
		}
		for _, p := range d.Removed {
			got = append(got, d.Provider+" -"+p.String())
		}
	}
	if strings.Join(got, " ") != "aws -203.0.113.0/24 cloudflare +10.10.0.0/16 cloudflare -10.9.0.0/16" {
		t.Errorf("diff: %v", got)
	}
	// Cloudflare's lists cut to one prefix of three: refused.
	good := snap.RawSHA256
	set(`{"ip_prefix":"203.0.113.0/24","service":"CLOUDFRONT"},{"ip_prefix":"198.51.100.0/24","service":"EC2"}`, "")
	if _, err := r.Run(ctx, ProviderRanges{}); err == nil || !strings.Contains(err.Error(), "cloudflare fell") {
		t.Fatalf("a shrunken list: %v", err)
	}
	if _, sha, _ := LoadProviderRanges(ctx, store); sha != good {
		t.Fatal("the copy in force changed after a refused refresh")
	}
	// A provider missing altogether is refused too.
	f.pages[ProviderURLs[4].URL] = []byte(`{"addresses":[],"ipv6_addresses":[]}`)
	if _, err := r.Run(ctx, ProviderRanges{}); err == nil {
		t.Fatal("an empty Fastly list was accepted")
	}
}
