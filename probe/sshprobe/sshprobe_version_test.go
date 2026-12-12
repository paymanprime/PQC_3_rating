package sshprobe

import "testing"

// TestVersionNamesTheProbingNotice: the SSH version string names the probe
// description file every scanner name serves (web/responder), and stays
// within RFC 4253's 255 bytes for a long zone.
func TestVersionNamesTheProbingNotice(t *testing.T) {
	v := VersionFor("scan.example.net")
	if v != "SSH-2.0-pqr_probe_1.0 +https://scan.example.net/.well-known/probing.txt" {
		t.Errorf("%q", v)
	}
	long := VersionFor("a-rather-long-scanner-subdomain-name.scan.some-long-company-domain-name.example.co.uk")
	if len(long)+2 > 255 {
		t.Errorf("%d bytes with CRLF", len(long)+2)
	}
}
