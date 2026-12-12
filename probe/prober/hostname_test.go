package prober

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// TestHostName: the probe host's name is its address's PTR under the scanner
// zone, confirmed forward; anything else is no name.
func TestHostName(t *testing.T) {
	ptr := map[string][]string{
		"203.0.113.10": {"p01.use1.scan.example.net."},
		"203.0.113.11": {"ec2-203-0-113-11.compute-1.amazonaws.com."},
		"203.0.113.12": {"p02.use1.scan.example.net."}, // forward points elsewhere
		"203.0.113.13": {"other.example.org.", "P03.USE1.Scan.Example.Net."},
	}
	fwd := map[string][]netip.Addr{
		"p01.use1.scan.example.net": {netip.MustParseAddr("203.0.113.10")},
		"p02.use1.scan.example.net": {netip.MustParseAddr("198.51.100.1")},
		"p03.use1.scan.example.net": {netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("203.0.113.13")},
	}
	la := func(_ context.Context, a string) ([]string, error) {
		if n, ok := ptr[a]; ok {
			return n, nil
		}
		return nil, errors.New("no PTR")
	}
	li := func(_ context.Context, _, n string) ([]netip.Addr, error) {
		if a, ok := fwd[n]; ok {
			return a, nil
		}
		return nil, errors.New("NXDOMAIN")
	}
	for addr, want := range map[string]string{
		"203.0.113.10": "p01.use1.scan.example.net",
		"203.0.113.11": "", // not under the zone
		"203.0.113.12": "", // not forward-confirmed
		"203.0.113.13": "p03.use1.scan.example.net",
		"203.0.113.99": "", // no PTR
		"not an addr":  "",
	} {
		if got := HostName(context.Background(), addr, "scan.example.net.", la, li); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
}
