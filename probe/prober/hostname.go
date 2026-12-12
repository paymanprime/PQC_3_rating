package prober

import (
	"context"
	"net/netip"
	"strings"
)

// HostName is this probe host's own name: the forward-confirmed reverse DNS
// name of its public address under the scanner zone (the probe region sets
// each address's PTR to pNN.<region>.<zone>). The EHLO name and the issuer
// fetcher's User-Agent carry it, and its web page is the probing notice, so
// a mail server checking the EHLO name against the connecting address finds
// them equal. Empty when no such name exists.
func HostName(ctx context.Context, addr, zone string,
	lookupAddr func(context.Context, string) ([]string, error),
	lookupIP func(context.Context, string, string) ([]netip.Addr, error)) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	names, err := lookupAddr(ctx, addr)
	if err != nil {
		return ""
	}
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if zone != "" && !strings.HasSuffix(n, "."+zone) {
			continue
		}
		ips, err := lookupIP(ctx, "ip", n)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if ip.Unmap() == a.Unmap() {
				return n
			}
		}
	}
	return ""
}
