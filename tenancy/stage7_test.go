package tenancy_test

// Stage 7's tables in the tenancy suite: the fourth-party graph's edges and
// classifications, and the tables later Stage 7 work adds.

import (
	"testing"

	"github.com/paymanprime/rating_pqc/tenancy"
)

var tablesStage7 = []string{"fp_edge", "fp_subject"}

func init() { tables = append(tables, tablesStage7...) }

func seedStage7(t *testing.T, e *env, x func(string, ...any), id func(string) string) {
	t.Helper()
	// Edges on S1's discovered host, A's and B's declared hosts, S1's and
	// S2's zones, S1's identity provider, and a host nobody monitors.
	for _, f := range []struct{ subject, kind, cat, prov string }{
		{"api.payroll.example", "host", "cdn", "cloudflare"}, {"sftp.payroll.example", "host", "cloud", "aws"},
		{"files.payroll.example", "host", "cdn", "fastly"}, {"payroll.example", "zone", "dns", "aws-route53"},
		{"ledger.example", "zone", "email", "microsoft-365"}, {"login.payroll.example", "idp", "idp", "okta"},
		{"nothing.example", "host", "cdn", "akamai"},
	} {
		x(`INSERT INTO pqr.fp_edge (subject, kind, category, provider, signal, evidence, confidence, observed_at)
			VALUES ($1, $2, $3, $4, 'test', 'x', 0.9, now())`, f.subject, f.kind, f.cat, f.prov)
	}
	x(`INSERT INTO pqr.fp_subject (subject, kind, version) VALUES ('api.payroll.example', 'host', 'v')`)
}

func (e *env) allowedStage7(pr principal, table string, r row, onList func(string) bool) bool {
	p := pr.p
	buyer := p.Tenant != "" && p.Supplier == ""
	contact := p.Role == tenancy.Supplier
	service := p.Role == tenancy.Service && p.Tenant == ""
	switch table {
	case "fp_edge":
		if service {
			return true
		}
		switch r["kind"] {
		case "host":
			for _, ep := range e.endpoints {
				if ep.host == r["subject"] && ((buyer && (ep.tenant == p.Tenant || (ep.tenant == "" && onList(ep.sup)))) ||
					(contact && ep.tenant == "" && ep.sup == p.Supplier)) {
					return true
				}
			}
		case "zone":
			sup := map[string]string{"payroll.example": S1, "ledger.example": S2, "mailer.example": S3}[r["subject"]]
			return (buyer && onList(sup)) || (contact && p.Supplier == sup)
		case "idp":
			// login.payroll.example is S1's discovered provider.
			return r["subject"] == "login.payroll.example" && ((buyer && onList(S1)) || (contact && p.Supplier == S1))
		}
		return false
	case "fp_subject":
		return service
	}
	return false
}

var wantStage7 = map[string]int{
	"A-owner/fp_edge": 5, "A-viewer/fp_edge": 5, "worker-A/fp_edge": 5, "B-owner/fp_edge": 4, "S1-contact/fp_edge": 3,
	"S2-contact/fp_edge": 1, "service/fp_edge": 7, "signer/fp_edge": -1,
	"A-owner/fp_subject": 0, "S1-contact/fp_subject": 0, "service/fp_subject": 1,
}

func (e *env) checkWritesStage7(t *testing.T, c *checker) {
	ownerA, worker, svc, s1 := principals[0], principals[6], principals[7], principals[4]
	ins := `INSERT INTO pqr.fp_edge (subject, kind, category, provider, signal, evidence, confidence, observed_at)
		VALUES ('api.payroll.example', 'host', 'cloud', 'evil', 'test', 'x', 1, now())`
	// Edges are the classifier's alone.
	c.ok(e.try(t, ownerA, ins) == "denied", "A's owner wrote an edge")
	c.ok(e.try(t, worker, ins) == "denied", "worker-A wrote an edge")
	c.ok(e.try(t, s1, ins) == "denied", "S1 wrote an edge about itself")
	c.ok(e.try(t, ownerA, `UPDATE pqr.fp_edge SET provider = 'evil'`) == "0", "A's owner changed an edge")
	c.ok(e.try(t, s1, `DELETE FROM pqr.fp_edge`) == "0", "S1 deleted its edges")
	c.ok(e.try(t, svc, ins) == "1", "the service could not write an edge")
	c.ok(e.try(t, ownerA, `UPDATE pqr.fp_subject SET version = 'x'`) == "0", "A's owner changed a classification")
}
