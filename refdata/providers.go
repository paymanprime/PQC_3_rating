package refdata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/paymanprime/rating_pqc/fourthparty"
)

// ProviderRanges fetches the address lists the fourth-party graph classifies
// with (Stage 7 plan, "Provider lists"): AWS's ip-ranges.json in full (a
// CLOUDFRONT range is a CDN edge, anything else cloud), Google Cloud's
// cloud.json, Cloudflare's and Fastly's lists. Each refresh logs, in its
// snapshot record, what each provider added and removed since the copy in
// force, so a reclassification can be explained.
type ProviderRanges struct{}

// Source implements Job.
func (ProviderRanges) Source() string { return "provider_ranges" }

// ProviderURLs are the published lists, in fetch order.
var ProviderURLs = []struct{ Name, URL string }{
	{"aws", "https://ip-ranges.amazonaws.com/ip-ranges.json"},
	{"google-cloud", "https://www.gstatic.com/ipranges/cloud.json"},
	{"cloudflare-v4", "https://www.cloudflare.com/ips-v4"},
	{"cloudflare-v6", "https://www.cloudflare.com/ips-v6"},
	{"fastly", "https://api.fastly.com/public-ip-list"},
}

// Fetch implements Job.
func (ProviderRanges) Fetch(ctx context.Context, f Fetcher) ([]File, string, error) {
	var out []File
	for _, u := range ProviderURLs {
		b, _, err := f.Fetch(ctx, u.URL)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", u.Name, err)
		}
		out = append(out, File{u.Name, b})
	}
	return out, "", nil
}

// MinProviderRanges guards against a truncated or emptied list: a refresh
// that loses more than half of any provider's prefixes is refused, and the
// copy in force stays.
const minKeptShare = 0.5

// Accept implements Job.
func (ProviderRanges) Accept(_ context.Context, fs []File, prev json.RawMessage) (any, int, map[string]any, error) {
	rg := fourthparty.NewRanges()
	for _, u := range ProviderURLs {
		b, ok := Get(fs, u.Name)
		if !ok {
			return nil, 0, nil, fmt.Errorf("missing %s", u.Name)
		}
		var err error
		switch u.Name {
		case "aws":
			err = rg.AddAWS(b)
		case "google-cloud":
			err = rg.AddGCP(b)
		case "cloudflare-v4", "cloudflare-v6":
			err = rg.AddList(b, "cloudflare", fourthparty.CDN)
		case "fastly":
			err = rg.AddFastly(b)
		}
		if err != nil {
			return nil, 0, nil, fmt.Errorf("%s: %w", u.Name, err)
		}
	}
	list := rg.List()
	count := map[string]int{}
	for _, r := range list {
		count[r.Provider]++
	}
	detail := map[string]any{"prefixes": count}
	for _, p := range []string{"aws", "aws-cloudfront", "google-cloud", "cloudflare", "fastly"} {
		if count[p] == 0 {
			return nil, 0, detail, fmt.Errorf("no prefixes for %s", p)
		}
	}
	if prev != nil {
		var old []fourthparty.Range
		if err := json.Unmarshal(prev, &old); err != nil {
			return nil, 0, nil, err
		}
		was := map[string]int{}
		for _, r := range old {
			was[r.Provider]++
		}
		for p, n := range was {
			if float64(count[p]) < minKeptShare*float64(n) {
				return nil, 0, detail, fmt.Errorf("%s fell from %d prefixes to %d", p, n, count[p])
			}
		}
		diff := fourthparty.Compare(old, list)
		detail["diff"] = diff
		changed := 0
		for _, d := range diff {
			changed += len(d.Added) + len(d.Removed)
		}
		detail["changed"] = changed
	}
	return list, len(list), detail, nil
}

// LoadProviderRanges returns the provider address lists in force and the
// SHA-256 of their raw bytes, which names the version edges were
// classified under.
func LoadProviderRanges(ctx context.Context, s Store) (*fourthparty.Ranges, string, error) {
	p, lg, err := LastGoodParsed(ctx, s, ProviderRanges{}.Source())
	if err != nil || lg == nil {
		return nil, "", errors.Join(err, ErrNoGoodCopy)
	}
	var list []fourthparty.Range
	if err := json.Unmarshal(p, &list); err != nil {
		return nil, "", err
	}
	return fourthparty.FromList(list), lg.RawSHA256, nil
}
