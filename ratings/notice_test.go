package ratings

import (
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/score"
)

// TestDescribeRemedies: a letter for method 1.3 says what lifts each cause
// (Stage 7 plan, "Edges and the origin leg"), once per kind of cause.
func TestDescribeRemedies(t *testing.T) {
	s := describe([]score.Finding{{Code: "CDNEDGE", Ref: "www:443/tls"}, {Code: "CDNEDGE", Ref: "api:443/tls"}, {Code: "SWSIGWEAK", Ref: "sw:openpgp:apt"}})
	if strings.Count(s, "What changes it back") != 2 || !strings.Contains(s, "CDN-to-origin leg") || !strings.Contains(s, "post-quantum") {
		t.Errorf("%s", s)
	}
	if s := describe([]score.Finding{{Code: "DNSSECNEUTRAL", Ref: "z"}}); strings.Contains(s, "What changes it back") {
		t.Errorf("a remedy for a finding that has none: %s", s)
	}
}
