package fourthparty

import (
	"context"
	"net/netip"
	"strings"

	"github.com/paymanprime/rating_pqc/discovery/dnsq"
)

// Resolver is what collection asks: addresses with the CNAME chain the
// answer carries, and NS or MX targets. *dnsq.Client is one.
type Resolver interface {
	Lookup(ctx context.Context, name string) (dnsq.Answer, error)
	Names(ctx context.Context, name string, qtype uint16) ([]string, error)
}

// DNSResult is one collection's result, as the probe host records it (probe FP):
// for a host, its CNAME chain hop by hop and its addresses; for a zone
// (Zone set), also its name servers and mail exchangers.
type DNSResult struct {
	Host  string       `json:"host"`
	Chain []string     `json:"chain,omitempty"`
	V4    []netip.Addr `json:"v4,omitempty"`
	V6    []netip.Addr `json:"v6,omitempty"`
	NX    bool         `json:"nx,omitempty"`
	Zone  bool         `json:"zone,omitempty"`
	NS    []string     `json:"ns,omitempty"`
	MX    []string     `json:"mx,omitempty"`
}

// MaxHops bounds the CNAME chain.
const MaxHops = 8

// Collect gathers the DNS signals for one name. The chain is followed one
// hop at a time: in the Stage 7 lab a resolver's canonical name was the
// first hop of a two-hop chain, which hid the CDN at the end. When an
// answer's chain stops short of addresses, the last hop is asked again.
// zone adds the NS and MX lookups (weekly, for a supplier's domain).
func Collect(ctx context.Context, r Resolver, host string, zone bool) (DNSResult, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	d := DNSResult{Host: host, Zone: zone}
	name := host
	for asked := 0; asked < MaxHops; asked++ {
		a, err := r.Lookup(ctx, name)
		if err != nil {
			return d, err
		}
		if a.NX {
			d.NX = name == host
			break
		}
		for _, c := range a.CNAMEs {
			if len(d.Chain) >= MaxHops {
				break
			}
			d.Chain = append(d.Chain, strings.TrimSuffix(c, "."))
		}
		d.V4, d.V6 = a.V4, a.V6
		if len(a.V4)+len(a.V6) > 0 || len(a.CNAMEs) == 0 || len(d.Chain) >= MaxHops {
			break
		}
		name = d.Chain[len(d.Chain)-1]
	}
	if zone {
		var err error
		if d.NS, err = r.Names(ctx, host, dnsq.TypeNS); err != nil {
			return d, err
		}
		if d.MX, err = r.Names(ctx, host, dnsq.TypeMX); err != nil {
			return d, err
		}
	}
	return d, nil
}

// Observation turns a host's (or zone's) result into the classifier's
// input. Issuer and identity-provider facts come from the TLS and OIDC
// probes and are added by the caller.
func (d DNSResult) Observation(supplier string) Observation {
	o := Observation{Supplier: supplier, Host: d.Host, Chain: d.Chain, NS: d.NS, MX: d.MX}
	if len(d.Chain) > 0 {
		o.CNAME = d.Chain[len(d.Chain)-1]
	}
	o.IPs = append(append([]netip.Addr(nil), d.V4...), d.V6...)
	if d.Zone {
		o.Zone = d.Host
	}
	return o
}
