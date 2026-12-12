package measures

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store/storetest"
)

// TestMeasures (X-12): each measure from its query on a small world, the
// same numbers on a second run, the billing export read, a month recorded
// once and only after it ends, and an as-of time past the observations
// kept refused.
func TestMeasures(t *testing.T) {
	su := storetest.New(t)
	ctx := context.Background()
	now := time.Now().UTC()
	m := MonthOf(now.AddDate(0, -1, 0), now)
	if !m.AsOf.Equal(m.To) {
		t.Fatalf("a past month is as of its end: %v %v", m.AsOf, m.To)
	}
	at := func(d time.Duration) time.Time { return m.AsOf.Add(d) }
	in := func(days int) time.Time { return m.From.Add(time.Duration(days)*24*time.Hour + 10*time.Hour) }
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	const (
		A, B, C = "50000000-0000-4000-8000-00000000000a", "50000000-0000-4000-8000-00000000000b", "50000000-0000-4000-8000-00000000000c"
		T1, T2  = "7e000000-0000-4000-8000-000000000001", "7e000000-0000-4000-8000-000000000002"
		U       = "0a000000-0000-4000-8000-000000000001"
	)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'A', 'a.example'), ($2, 'B', 'b.example'), ($3, 'C', 'c.example')`, A, B, C)
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Bank'), ($2, 'Insurer')`, T1, T2)
	// Coverage: A's two endpoints (one observed two hours before the as-of
	// time), B's one (observed 30 hours before), C's removed one (observed).
	for _, e := range []struct {
		sup, host string
		obs       time.Duration
		removed   bool
	}{{A, "api.a.example", -2 * time.Hour, false}, {A, "www.a.example", 0, false}, {B, "api.b.example", -30 * time.Hour, false}, {C, "api.c.example", -time.Hour, true}} {
		var removed any
		if e.removed {
			removed = at(-48 * time.Hour)
		}
		x(`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, source, attribution, created_at, removed_at)
			VALUES ($1, $2, 443, 'tls', 'discovered', 'own', $3, $4)`, e.sup, e.host, m.From.AddDate(0, 0, -20), removed)
		x(`INSERT INTO pqr.target (host, port, protocol) VALUES ($1, 443, 'tls')`, e.host)
		if e.obs != 0 {
			x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome) SELECT id, 'us-east-1', 'P1a', $2, 'ok' FROM pqr.target WHERE host = $1`, e.host, at(e.obs))
		}
	}
	// An observation after the as-of time does not count.
	x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome) SELECT id, 'us-east-1', 'P1a', $1, 'ok' FROM pqr.target WHERE host = 'www.a.example'`, at(time.Hour))

	// Reuse: T1 asks A, which had answered before, and releases in the
	// month (reused); T2 asks B, whose answer came after the request; T1
	// asks C, which releases nothing; a request from the month before.
	x(`INSERT INTO pqr.answer (supplier_id, question_id, status, submitted_at) VALUES ($1, 'L1', 'submitted', $4), ($2, 'L1', 'submitted', $5), ($3, 'L1', 'draft', NULL)`,
		A, B, C, m.From.AddDate(0, 0, -40), in(6))
	camp := func(ten, sup string, sent time.Time) {
		x(`INSERT INTO pqr.campaign (tenant_id, supplier_id, tier, from_name, contact_email, send_at, due_at, created_by, sent_at)
			VALUES ($1, $2, 1, 'Bank', 'it@x.example', $3, $3::timestamptz + interval '30 days', $4, $3)`, ten, sup, sent, U)
	}
	camp(T1, A, in(2))
	camp(T2, B, in(3))
	camp(T1, C, in(4))
	camp(T2, A, m.From.AddDate(0, 0, -3))
	x(`INSERT INTO pqr.release_grant (supplier_id, tenant_id, granted_at) VALUES ($1, $3, $4), ($2, $5, $6)`, A, B, T1, in(5), T2, in(8))

	// Graded reviews: two hand grades and a confirmed assessment in the
	// month; an assessment applied without a signer; a hand grade the month
	// before.
	var answer string
	if err := su.QueryRow(`SELECT id::text FROM pqr.answer WHERE supplier_id = $1`, A).Scan(&answer); err != nil {
		t.Fatal(err)
	}
	for i, g := range []struct {
		source  string
		confirm bool
		day     int
	}{{"signer", false, 1}, {"signer", true, 2}, {"assessor", true, 3}, {"assessor", false, 4}, {"signer", false, -5}} {
		x(`INSERT INTO pqr.grade_queue (supplier_id, answer_id, question_id, state, source, assessor, rubric, grade, graded_by, graded_at, band_change_confirmed)
			VALUES ($1, $2, $3, 'graded', $4, CASE WHEN $4 = 'assessor' THEN 'lab' END, 1, 2, 'c@rating.example', $5, $6)`,
			A, answer, "Q"+string(rune('a'+i)), g.source, m.From.Add(time.Duration(g.day)*24*time.Hour+time.Hour), g.confirm)
	}

	// Platforms: one billed with a request in the month; one unbilled; one
	// billed and disabled before the month ended.
	for _, p := range []struct {
		name, cus string
		disabled  any
	}{{"Panorays", "cus_1", nil}, {"Unbilled", "", nil}, {"Gone", "cus_3", in(10)}} {
		x(`INSERT INTO pqr.platform (name, stripe_customer, created_by, created_at, disabled_at) VALUES ($1, $2, 'c', $3, $4)`, p.name, p.cus, m.From.AddDate(0, -1, 0), p.disabled)
		x(`INSERT INTO pqr.platform_usage (platform_id, request_id, at, route, records) SELECT id, 'r-' || name, $2, '/data/v1/ratings', 3 FROM pqr.platform WHERE name = $1`, p.name, in(12))
	}

	bill, err := ReadBilling("stripe-2028-10.csv", strings.NewReader("customer,tenant_id,status,annual_value_usd\ncus_a,"+T1+",active,100000\ncus_b,"+T2+",active,50000\ncus_c,,canceled,20000\ncus_d,,active,x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if bill.Paying != 2 || bill.ARR != 150000 || len(bill.Problems) != 1 {
		t.Errorf("billing %+v", bill)
	}
	if _, err := ReadBilling("x.csv", strings.NewReader("name,value\n")); err == nil {
		t.Error("an export without the agreed header")
	}

	ms, err := Compute(ctx, su, m, bill, now)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range ms {
		got[x.Key] = x.Format()
		t.Logf("%-20s %-22s %s", x.Name, x.Format(), x.Definition)
	}
	want := map[string]string{"monitored_suppliers": "1", "fresh_coverage": "33.33% (1 of 3)", "reuse_rate": "33.33% (1 of 3)",
		"graded_reviews": "3", "platforms_licensed": "1", "customers": "2", "arr_usd": "$150000"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}
	// A second person, the same queries, the same time: the same numbers.
	again, err := Compute(ctx, su, m, bill, now)
	if err != nil {
		t.Fatal(err)
	}
	for i := range ms {
		if ms[i].Value != again[i].Value || ms[i].QuerySHA() != again[i].QuerySHA() {
			t.Errorf("%s did not reproduce", ms[i].Key)
		}
	}
	// Without the billing export, customers and ARR are missing, not zero.
	nob, _ := Compute(ctx, su, m, nil, now)
	if nob[1].Missing == "" || nob[1].Format() != "-" {
		t.Errorf("customers without billing: %+v", nob[1])
	}

	cur := MonthOf(now, now)
	if _, _, err := Record(ctx, su, cur, ms, "c", now); err == nil {
		t.Error("recorded a month that has not ended")
	}
	// The scheduled run at the month's end, without the billing export;
	// customers and ARR added by hand later; a recorded value stands.
	added, kept, err := Record(ctx, su, m, nob, "scheduler", now)
	if err != nil || len(added) != 5 || len(kept) != 0 {
		t.Fatalf("first record: %v %v %v", added, kept, err)
	}
	added, kept, err = Record(ctx, su, m, ms, "c", now)
	if err != nil || strings.Join(added, ",") != "customers,arr_usd" || len(kept) != 5 {
		t.Errorf("second record: %v %v %v", added, kept, err)
	}
	ms[0].Value++
	if _, kept, _ := Record(ctx, su, m, ms, "c", now); !strings.Contains(strings.Join(kept, " "), "monitored_suppliers (recorded 1; the query now gives 2)") {
		t.Errorf("a changed value: %v", kept)
	}
	ds, err := Domains(ctx, su, m)
	if err != nil || strings.Join(ds, ",") != "a.example" {
		t.Errorf("domains %v %v", ds, err)
	}
	series, err := Series(ctx, su)
	if err != nil || len(series) != 7 {
		t.Fatalf("series %d %v", len(series), err)
	}
	app, _ := storetest.Roles(t, su)
	if _, err := app.Exec(`INSERT INTO pqr.measure_value (month, measure, value, as_of, source, query_sha256, computed_by)
		VALUES ('2020-01-01', 'x', 1, now(), 'query', repeat('a', 64), 'x')`); err == nil {
		t.Error("the application wrote a measure")
	}

	if _, err := Compute(ctx, su, MonthOf(now.AddDate(0, -4, 0), now), nil, now); err == nil {
		t.Error("computed coverage past the observations kept")
	}
}
