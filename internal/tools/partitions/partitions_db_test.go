package partitions

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// TestConversion: migration 0020 on a table that already has observations
// keeps every row, continues the identifiers after the last, and leaves
// the shared-observation key working.
func TestConversion(t *testing.T) {
	db := storetest.NewEmpty(t)
	ctx := context.Background()
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	x(`CREATE TABLE IF NOT EXISTS schema_migration (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`)
	x(`INSERT INTO schema_migration (name) VALUES ('0020_partitions.sql')`)
	if _, err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	x(`INSERT INTO pqr.target (host, port, protocol) VALUES ('a.example', 443, 'tls')`)
	x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome) SELECT id, 'us-east-1', 'P1a', now() - g * interval '1 day', 'ok'
		FROM pqr.target, generate_series(0, 199) g`)
	var maxBefore int64
	_ = db.QueryRow(`SELECT max(id) FROM pqr.observation`).Scan(&maxBefore)
	x(`DELETE FROM schema_migration WHERE name = '0020_partitions.sql'`)
	if _, err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	var n, archived int
	var lower time.Time
	_ = db.QueryRow(`SELECT count(*) FROM pqr.observation`).Scan(&n)
	_ = db.QueryRow(`SELECT count(*) FROM pqr.observation_archive`).Scan(&archived)
	_ = db.QueryRow(`SELECT lower FROM pqr.observation_archive_span`).Scan(&lower)
	if n != 200 || archived != 200 || day(lower) != day(time.Now().Add(-199*24*time.Hour)) {
		t.Fatalf("after conversion: %d rows, %d in the archive, from %s", n, archived, day(lower))
	}
	var id int64
	if err := db.QueryRow(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome) SELECT id, 'us-east-1', 'P1a', now(), 'ok' FROM pqr.target RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if id <= maxBefore {
		t.Errorf("new identifier %d does not follow the last, %d", id, maxBefore)
	}
	var parts int
	_ = db.QueryRow(`SELECT count(*) FROM pg_inherits WHERE inhparent = 'pqr.observation'::regclass`).Scan(&parts)
	if parts != 9 {
		t.Errorf("%d partitions: the archive and eight days from tomorrow, want 9", parts)
	}
}

// TestMaintenance (X-07's database part): a hundred days on, with four
// writers inserting into today's partition and two readers reading the
// last week, maintenance creates seven days ahead, rolls up every day it
// keeps or drops, detaches and drops the archive and the ten oldest days
// concurrently, with no writer or reader error; a day without a rollup is
// held; a week's query plans seven partitions; a row for a day with no
// partition fails.
func TestMaintenance(t *testing.T) {
	db := storetest.New(t)
	ctx := context.Background()
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	x(`DROP TABLE pqr.observation_test_future`)
	var bound time.Time
	if err := db.QueryRow(`SELECT upper FROM pqr.observation_archive_span`).Scan(&bound); err != nil {
		t.Fatal(err)
	}
	bound = bound.UTC()
	today := bound.AddDate(0, 0, 100)
	x(`INSERT INTO pqr.target (host, port, protocol) VALUES ('a.example', 443, 'tls'), ('b.example', 443, 'tls')`)
	for d := bound; d.Before(today); d = d.AddDate(0, 0, 1) {
		x(`SELECT pqr.observation_ensure_day($1::date)`, day(d))
	}
	// Three observations a day for each target, in the archive's last day
	// and every day since.
	x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class)
		SELECT t.id, 'us-east-1', 'P1a', $1::timestamptz + g * interval '8 hours', 'ok', CASE WHEN g % 2 = 0 THEN 'hybrid' ELSE 'classical' END
		FROM pqr.target t, generate_series(-3, 3*100 - 1) g`, bound)
	plan, err := Plan(ctx, db, today, Ahead, Keep)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, a := range plan {
		count[a.Action]++
	}
	// Nothing is rolled up yet: every old partition is held, every day a
	// partition holds is to be rolled up, and eight days are to be made.
	if count["create"] != 8 || count["hold-no-rollup"] != 11 || count["detach"] != 0 || count["rollup"] < 100 {
		t.Fatalf("plan before any rollup: %v", count)
	}

	// Writers and readers run alongside.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []string
	var longest time.Duration
	at := today.Add(12 * time.Hour)
	x(`SELECT pqr.observation_ensure_day($1::date)`, day(today))
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				s := time.Now()
				_, err := db.Exec(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome) SELECT id, 'eu-central-1', 'P1a', $1, 'ok' FROM pqr.target LIMIT 1`, at)
				d := time.Since(s)
				mu.Lock()
				if err != nil {
					errs = append(errs, err.Error())
				}
				if d > longest {
					longest = d
				}
				mu.Unlock()
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	for r := 0; r < 2; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				var n int
				if err := db.QueryRow(`SELECT count(*) FROM pqr.observation WHERE at >= $1`, today.AddDate(0, 0, -7)).Scan(&n); err != nil {
					mu.Lock()
					errs = append(errs, err.Error())
					mu.Unlock()
				}
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	rep, err := Run(ctx, db, today, Ahead, Keep, nil)
	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("maintenance: %d created, %d days rolled up (%d observations), %d detached, %d held; longest insert alongside %v",
		len(rep.Created), len(rep.Rolled), rep.Rows, len(rep.Detached), len(rep.Held), longest)
	if len(errs) > 0 {
		t.Errorf("%d writer or reader errors, first: %s", len(errs), errs[0])
	}
	if len(rep.Created) != 7 || len(rep.Detached) != 11 || len(rep.Held) != 0 || !strings.Contains(strings.Join(rep.Detached, " "), "observation_archive") {
		t.Errorf("report: %+v", rep)
	}
	// What was dropped is in the rollups.
	var rolled, daily int
	_ = db.QueryRow(`SELECT count(*) FROM pqr.observation_rollup`).Scan(&rolled)
	_ = db.QueryRow(`SELECT coalesce(sum(observations), 0) FROM pqr.observation_daily WHERE day < $1::date`, day(bound.AddDate(0, 0, 10))).Scan(&daily)
	if daily != 2*(3+30) {
		t.Errorf("rollups of the dropped days hold %d observations, want %d", daily, 2*(3+30))
	}
	var parts int
	_ = db.QueryRow(`SELECT count(*) FROM pg_inherits WHERE inhparent = 'pqr.observation'::regclass`).Scan(&parts)
	if parts != 90+8 {
		t.Errorf("%d partitions remain, want 90 kept and today with seven ahead", parts)
	}
	// A day whose rollup is missing is held, not dropped.
	x(`DELETE FROM pqr.observation_rollup WHERE day = $1::date`, day(bound.AddDate(0, 0, 10)))
	plan, _ = Plan(ctx, db, today.AddDate(0, 0, 1), Ahead, Keep)
	held := false
	for _, a := range plan {
		held = held || (a.Action == "hold-no-rollup" && day(a.Day) == day(bound.AddDate(0, 0, 10)))
	}
	if !held {
		t.Errorf("a day without its rollup is not held: %+v", plan)
	}
	// A week's query touches a week's partitions.
	var explain string
	if err := db.QueryRow(`EXPLAIN (FORMAT JSON) SELECT count(*) FROM pqr.observation WHERE at >= $1 AND at < $2`,
		today.AddDate(0, 0, -7), today).Scan(&explain); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(explain, `"Relation Name": "observation_2`); n != 7 {
		t.Errorf("a one-week query plans %d partitions", n)
	}
	// No default partition: a row for a day without one fails.
	_, err = db.Exec(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome) SELECT id, 'x', 'P1a', $1, 'ok' FROM pqr.target LIMIT 1`, today.AddDate(0, 0, 30))
	if err == nil || !strings.Contains(err.Error(), "no partition") {
		t.Errorf("a row for a day without a partition: %v", err)
	}
	// The worker's hourly health check sees the days ahead.
	var ahead, heldN int
	if err := db.QueryRow(`SELECT days_ahead, held FROM pqr.observation_partition_health($1::date)`, day(today)).Scan(&ahead, &heldN); err != nil {
		t.Fatal(err)
	}
	if ahead != 8 || heldN != 0 {
		t.Errorf("health: %d days ahead, %d held", ahead, heldN)
	}
	if rolled < 101 {
		t.Errorf("%d days rolled up", rolled)
	}
}
