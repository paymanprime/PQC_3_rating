package monitor

import (
	"context"
	"testing"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

// TestFreshness (X-11): the share of monitored endpoints observed within 26
// hours, overall and (Stage 7) from each region, and the suppliers
// monitored, counted without any tenant's list leaving.
func TestFreshness(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	for _, q := range []string{
		`INSERT INTO pqr.tenant (id, name) VALUES ('7e000000-0000-4000-8000-000000000001', 'Bank')`,
		`INSERT INTO pqr.supplier (id, name, domain) VALUES ('50000000-0000-4000-8000-000000000001', 'A', 'a.example'), ('50000000-0000-4000-8000-000000000002', 'B', 'b.example')`,
		`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ('7e000000-0000-4000-8000-000000000001', '50000000-0000-4000-8000-000000000001', 1)`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for i, h := range []string{"fresh.a.example", "stale.a.example", "never.a.example", "removed.a.example"} {
		if _, err := su.Exec(`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, source, attribution, removed_at)
			VALUES ('50000000-0000-4000-8000-000000000001', $1, 443, 'tls', 'discovered', 'own', CASE WHEN $2 = 3 THEN now() END)`, h, i); err != nil {
			t.Fatal(err)
		}
		if _, err := su.Exec(`INSERT INTO pqr.target (host, port, protocol) VALUES ($1, 443, 'tls')`, h); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := su.Exec(`INSERT INTO pqr.observation_state (target_id, observed_at) SELECT id, CASE host WHEN 'fresh.a.example' THEN now() - interval '2 hours'
		ELSE now() - interval '30 hours' END FROM pqr.target WHERE host IN ('fresh.a.example', 'stale.a.example', 'removed.a.example')`); err != nil {
		t.Fatal(err)
	}
	// Stage 7, by region: each region plans P1a for every TLS target; the
	// fresh host was observed from Virginia and Frankfurt, the stale one
	// from Virginia 30 hours ago, and Oregon's probes stopped.
	for _, q := range []string{
		`INSERT INTO pqr.mon_job (target_id, day, probe, region, at, conns)
			SELECT t.id, (now() AT TIME ZONE 'UTC')::date, 'P1a', r, now(), 1 FROM pqr.target t, unnest(ARRAY['us-east-1', 'us-west-2', 'eu-central-1']) r`,
		`INSERT INTO pqr.observation (target_id, region, probe, at, outcome)
			SELECT id, r, 'P1a', now() - interval '3 hours', 'ok' FROM pqr.target, unnest(ARRAY['us-east-1', 'eu-central-1']) r WHERE host = 'fresh.a.example'`,
		`INSERT INTO pqr.observation (target_id, region, probe, at, outcome)
			SELECT id, 'us-east-1', 'P1a', now() - interval '30 hours', 'ok' FROM pqr.target WHERE host = 'stale.a.example'`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	d := &Deps{DB: app}
	f, err := d.ReadFreshness(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f.Wanted != 3 || f.Fresh != 1 || f.Suppliers != 1 || f.Percent() < 33 || f.Percent() > 34 {
		t.Errorf("%+v %.1f%%", f, f.Percent())
	}
	got := map[string]float64{}
	d.Metric = func(_ context.Context, name string, v float64) { got[name] = v }
	d.RegionMetric = func(_ context.Context, name, region string, v float64) { got[name+"/"+region] = v }
	if err := d.freshness(context.Background(), nil, jobq.Job{}); err != nil {
		t.Fatal(err)
	}
	if got["SuppliersMonitored"] != 1 || got["EndpointsMonitored"] != 3 {
		t.Errorf("metrics %v", got)
	}
	third := 100.0 / 3
	if got["RegionObservedWithin26hPercent/us-east-1"] != third || got["RegionObservedWithin26hPercent/eu-central-1"] != third {
		t.Errorf("region metrics %v", got)
	}
	if v, ok := got["RegionObservedWithin26hPercent/us-west-2"]; !ok || v != 0 {
		t.Errorf("a region whose probes stopped: %v %v", v, ok)
	}
	// Tomorrow and seven days after it have partitions (today is in the
	// archive the migration made); nothing is held.
	if got["ObservationDaysAhead"] != 8 || got["ObservationDaysHeld"] != 0 {
		t.Errorf("partition metrics %v", got)
	}
}
