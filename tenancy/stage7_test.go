package tenancy_test

// Stage 7's tables in the tenancy suite: the fourth-party graph's edges and
// classifications, and the tables later Stage 7 work adds.

import (
	"testing"

	"github.com/paymanprime/rating_pqc/tenancy"
)

var tablesStage7 = []string{"fp_edge", "fp_subject", "sw_channel", "ct_log", "ct_found", "ct_compare",
	"observation_daily", "observation_rollup", "observation_archive_span", "signer_qualification", "measure_value"}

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
	// CT ingestion: a log, a hostname found for S1, a comparison.
	x(`INSERT INTO pqr.ct_log (name, url, created_by) VALUES ('argon', 'https://ct.example/argon', 't')`)
	x(`INSERT INTO pqr.ct_found (host, supplier_id, log_id, entry_index, entry_time) SELECT 'new.payroll.example', $1, id, 1, now() FROM pqr.ct_log`, S1)
	x(`INSERT INTO pqr.ct_compare (day, domain, supplier_id, api_names, found, extra, since) VALUES (current_date, 'payroll.example', $1, 1, 1, 0, now())`, S1)
	// Observation rollups (the archive's span is the migration's).
	x(`INSERT INTO pqr.observation_daily (day, target_id, probe, region, observations, ok) VALUES (current_date - 1, 1, 'P1a', 'us-east-1', 3, 3)`)
	x(`INSERT INTO pqr.observation_rollup (day, rows) VALUES (current_date - 1, 3)`)
	// A recorded month-24 measure.
	x(`INSERT INTO pqr.measure_value (month, measure, value, as_of, source, query_sha256, computed_by)
		VALUES ('2028-10-01', 'graded_reviews', 137, '2028-11-01', 'query', repeat('a', 64), 'scheduler')`)
	// The second signer's qualification.
	x(`INSERT INTO pqr.signer_qualification (trainee, signer, opened_on, closes_on, opened_by)
		VALUES ('analyst@rating.example', 'c@rating.example', '2028-07-03', '2028-09-29', 'c')`)
	// Software channels: S1's own, A's and B's private ones for S1, S2's own.
	for _, c := range []struct{ name, sup, ten, src, path string }{
		{"sw_s1", S1, "", "supplier", "/s1"}, {"sw_s1_A", S1, A, "buyer", "/a"}, {"sw_s1_B", S1, B, "buyer", "/b"}, {"sw_s2", S2, "", "supplier", "/s2"},
	} {
		x(`INSERT INTO pqr.sw_channel (id, supplier_id, tenant_id, kind, ref, host, path, source) VALUES ($1, $2, NULLIF($3, '')::uuid, 'openpgp',
			'https://apt.example' || $5, 'apt.example', $5, $4)`, id(c.name), c.sup, c.ten, c.src, c.path)
	}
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
	case "fp_subject", "ct_log", "ct_found", "ct_compare", "observation_daily", "observation_rollup", "observation_archive_span", "measure_value":
		return service
	case "signer_qualification":
		return service || pr.db == "grader"
	case "sw_channel":
		_, private := r["tenant_id"]
		return service || (buyer && (r["tenant_id"] == p.Tenant || (!private && onList(r["supplier_id"])))) ||
			(contact && !private && r["supplier_id"] == p.Supplier)
	}
	return false
}

var wantStage7 = map[string]int{
	"A-owner/fp_edge": 5, "A-viewer/fp_edge": 5, "worker-A/fp_edge": 5, "B-owner/fp_edge": 4, "S1-contact/fp_edge": 3,
	"S2-contact/fp_edge": 1, "service/fp_edge": 7, "signer/fp_edge": -1,
	"A-owner/fp_subject": 0, "S1-contact/fp_subject": 0, "service/fp_subject": 1,
	"A-owner/sw_channel": 3, "A-viewer/sw_channel": 3, "worker-A/sw_channel": 3, "B-owner/sw_channel": 2, "S1-contact/sw_channel": 1,
	"S2-contact/sw_channel": 1, "service/sw_channel": 4, "signer/sw_channel": -1,
	"service/ct_log": 1, "service/ct_found": 1, "service/ct_compare": 1, "A-owner/ct_found": 0, "S1-contact/ct_found": 0,
	"worker-A/ct_log": 0, "signer/ct_found": -1,
	"service/observation_daily": 1, "service/observation_rollup": 1, "service/observation_archive_span": 1, "A-owner/observation_daily": 0,
	"S1-contact/observation_rollup": 0,
	"service/signer_qualification":  1, "signer/signer_qualification": 1, "A-owner/signer_qualification": 0, "worker-A/signer_qualification": 0,
	"S1-contact/signer_qualification": 0,
	"service/measure_value":           1, "A-owner/measure_value": 0, "worker-A/measure_value": 0, "S1-contact/measure_value": 0, "signer/measure_value": -1,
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
	c.ok(e.try(t, s1, `INSERT INTO pqr.ct_found (host, supplier_id, log_id, entry_index, entry_time) VALUES ('x.payroll.example', $1, 1, 2, now())`, S1) == "denied",
		"S1 recorded a hostname")
	c.ok(e.try(t, worker, `UPDATE pqr.ct_log SET position = 0`) == "0", "worker-A moved a log's position")
	c.ok(e.try(t, svc, `DELETE FROM pqr.observation_rollup`) == "denied", "the service deleted a rollup marker directly")
	c.ok(e.try(t, ownerA, `SELECT pqr.observation_rollup_day(current_date)`) != "1", "A's owner rolled up a day")
	c.ok(e.try(t, ownerA, `SELECT pqr.observation_ensure_day(current_date + 30)`) != "1", "A's owner created a partition")

	// The second signer's qualification is the service's to open and decide
	// (the admin command); the signer reads it; nobody reads the pairs but
	// the service.
	signer := principals[9]
	open := `INSERT INTO pqr.signer_qualification (trainee, signer, opened_on, closes_on, opened_by)
		VALUES ('b-analyst@rating.example', 'c@rating.example', '2028-07-03', '2028-09-29', 'c')`
	c.ok(e.try(t, signer, open) == "denied", "the signer opened a qualification")
	c.ok(e.try(t, ownerA, open) == "denied", "A's owner opened a qualification")
	c.ok(e.try(t, svc, open) == "1", "the service could not open a qualification")
	c.ok(e.try(t, signer, `UPDATE pqr.signer_qualification SET state = 'qualified', decision = '{"qualified": true}', decided_at = now(), decided_by = 'x'`) != "1",
		"the signer qualified a trainee")
	c.ok(e.try(t, svc, `UPDATE pqr.signer_qualification SET state = 'qualified', decision = '{"qualified": false}', decided_at = now(), decided_by = 'x'`) != "1",
		"the service recorded a failing decision as qualified")
	c.ok(e.try(t, ownerA, `SELECT * FROM pqr.qualification_pairs((SELECT id FROM pqr.signer_qualification LIMIT 1))`) == "0",
		"A's owner read qualification pairs")

	// The month-24 measures are recorded by the admin task alone, once.
	mv := `INSERT INTO pqr.measure_value (month, measure, value, as_of, source, query_sha256, computed_by)
		VALUES ('2028-09-01', 'graded_reviews', 1, '2028-10-01', 'query', repeat('b', 64), 'x')`
	c.ok(e.try(t, svc, mv) == "denied", "the service recorded a measure")
	c.ok(e.try(t, ownerA, mv) == "denied", "A's owner recorded a measure")
	c.ok(e.try(t, svc, `UPDATE pqr.measure_value SET value = 1`) == "denied", "the service changed a recorded measure")

	// Software channels: a buyer declares for a supplier on its list, as
	// itself; a supplier for itself; discovery as the service.
	analystA, viewerA, s2 := principals[1], principals[2], principals[5]
	ch := `INSERT INTO pqr.sw_channel (supplier_id, tenant_id, kind, ref, host, path, source, created_by)
		VALUES ($1, $2, 'openpgp', 'https://x.example/r', 'x.example', $3, $4, $5)`
	c.ok(e.try(t, analystA, ch, S1, A, "/n1", "buyer", UAan) == "1", "A's analyst could not declare a channel")
	c.ok(e.try(t, viewerA, ch, S1, A, "/n2", "buyer", UAvw) == "denied", "A's viewer declared a channel")
	c.ok(e.try(t, ownerA, ch, S3, A, "/n3", "buyer", UA) == "denied", "A declared a channel for a supplier not on its list")
	c.ok(e.try(t, ownerA, ch, S1, A, "/n4", "buyer", UAan) == "denied", "A's owner declared as someone else")
	c.ok(e.try(t, ownerA, ch, S1, nil, "/n5", "supplier", UA) == "denied", "a buyer declared in the supplier's name")
	c.ok(e.try(t, s1, ch, S1, nil, "/n6", "supplier", US1) == "1", "S1 could not declare its own channel")
	c.ok(e.try(t, s1, ch, S2, nil, "/n7", "supplier", US1) == "denied", "S1 declared for S2")
	c.ok(e.try(t, s1, ch, S1, A, "/n8", "buyer", US1) == "denied", "S1 declared a buyer's channel")
	c.ok(e.try(t, svc, ch, S1, nil, "/n9", "discovered", nil) == "1", "the service could not record a discovered channel")
	c.ok(e.try(t, ownerA, ch, S1, nil, "/n10", "discovered", UA) == "denied", "A's owner recorded a discovered channel")
	// Only removal changes a channel, and only by whoever may declare it.
	c.ok(e.try(t, ownerA, `UPDATE pqr.sw_channel SET removed_at = now() WHERE id = $1`, e.ids["sw_s1_B"]) == "0", "A removed B's channel")
	c.ok(e.try(t, ownerA, `UPDATE pqr.sw_channel SET removed_at = now() WHERE id = $1`, e.ids["sw_s1"]) == "0", "A removed S1's own channel")
	c.ok(e.try(t, s2, `UPDATE pqr.sw_channel SET removed_at = now() WHERE id = $1`, e.ids["sw_s1"]) == "0", "S2 removed S1's channel")
	c.ok(e.try(t, s1, `UPDATE pqr.sw_channel SET removed_at = now() WHERE id = $1`, e.ids["sw_s1_A"]) == "0", "S1 removed A's channel")
	c.ok(e.try(t, ownerA, `UPDATE pqr.sw_channel SET host = 'evil.example' WHERE id = $1`, e.ids["sw_s1_A"]) == "denied", "A's owner moved a channel")
	c.ok(e.try(t, ownerA, `UPDATE pqr.sw_channel SET removed_at = now() WHERE id = $1`, e.ids["sw_s1_A"]) == "1", "A's owner could not remove its channel")
	c.ok(e.try(t, s1, `UPDATE pqr.sw_channel SET removed_at = now() WHERE id = $1`, e.ids["sw_s1"]) == "1", "S1 could not remove its channel")
}
