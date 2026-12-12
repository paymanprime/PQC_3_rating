// Package measures computes the month-24 measures (Stage 7 plan, "Month-24
// measures and the funding decision"; X-12) exactly, from the database,
// each from one fixed query printed beside its value, so that a second
// person can reproduce the numbers. Definitions are fixed here, in advance:
//
//   - Monitored suppliers: distinct suppliers with at least one live endpoint
//     observed in the 26 hours before the as-of time.
//   - Fresh coverage: the share of live endpoints (TLS, SSH and mail) observed
//     in those 26 hours.
//   - Customers and ARR: paying tenants, and their annualised contract value,
//     from the billing system's export (not the database).
//   - Reuse rate: of the evidence requests (campaigns) sent in the month, the
//     share the supplier answered by releasing to that buyer, in the month,
//     answers it had already submitted before the request was sent.
//   - Graded reviews: grades signed by a person in the month: hand grades,
//     and verified or assessed grades a signer confirmed.
//   - Platforms licensed: platforms with a billing account, not disabled at
//     the month's end, with a metered data API request in the month.
//
// The queries run as the admin task's user (a member of pqr_owner), in one
// read-only snapshot.
package measures

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

// Measure is one line of the report.
type Measure struct {
	Key, Name, Definition string
	Base                  string // the 5 December base case
	Query                 string // the SQL, or how the billing export was read
	Source                string // "query" or the billing export's name
	Num, Den              float64
	Value                 float64
	Unit                  string // count, percent, usd
	Missing               string // why there is no value (no billing export)
}

// QuerySHA is the hash recorded beside a value.
func (m Measure) QuerySHA() string {
	h := sha256.Sum256([]byte(m.Query))
	return hex.EncodeToString(h[:])
}

// Format is the value as reported.
func (m Measure) Format() string {
	if m.Missing != "" {
		return "-"
	}
	switch m.Unit {
	case "percent":
		return fmt.Sprintf("%.2f%% (%.0f of %.0f)", m.Value, m.Num, m.Den)
	case "usd":
		return fmt.Sprintf("$%.0f", m.Value)
	}
	return strconv.FormatFloat(m.Value, 'f', -1, 64)
}

// FreshWithin is the window the coverage measures look back over.
const FreshWithin = 26 * time.Hour

// Keep is how long raw observations are kept (internal/tools/partitions):
// the coverage measures cannot be computed for an as-of time older.
const Keep = 90 * 24 * time.Hour

// The queries: $1 the month's start, $2 the next month's start, $3 the as-of
// time (UTC).
const (
	qCoverage = `WITH live AS (
  SELECT e.supplier_id, t.id AS target_id
    FROM pqr.endpoint e
    JOIN pqr.target t ON t.host = e.host AND t.port = e.port AND t.protocol = e.protocol
   WHERE e.created_at <= $3 AND (e.removed_at IS NULL OR e.removed_at > $3)),
seen AS (
  SELECT DISTINCT o.target_id FROM pqr.observation o
   WHERE o.at > $3::timestamptz - interval '26 hours' AND o.at <= $3)
SELECT (SELECT count(DISTINCT l.supplier_id) FROM live l JOIN seen s USING (target_id)),
       (SELECT count(DISTINCT l.target_id) FROM live l JOIN seen s USING (target_id)),
       (SELECT count(DISTINCT target_id) FROM live)
 WHERE $1::timestamptz < $2::timestamptz`

	qReuse = `SELECT count(*) FILTER (WHERE EXISTS (
         SELECT 1 FROM pqr.release_grant g
          WHERE g.supplier_id = c.supplier_id AND g.tenant_id = c.tenant_id
            AND g.granted_at >= c.sent_at AND g.granted_at < $2
            AND EXISTS (SELECT 1 FROM pqr.answer a
                         WHERE a.supplier_id = c.supplier_id AND a.status = 'submitted' AND a.submitted_at < c.sent_at
                           AND (g.artefact_id IS NULL OR a.artefact_id = g.artefact_id)))),
       count(*)
  FROM pqr.campaign c
 WHERE c.sent_at >= $1 AND c.sent_at < $2 AND $3::timestamptz >= $1`

	qGraded = `SELECT count(*) FROM pqr.grade_queue q
 WHERE q.state = 'graded' AND q.graded_at >= $1 AND q.graded_at < $2 AND q.graded_by IS NOT NULL
   AND (q.source = 'signer' OR q.band_change_confirmed) AND $3::timestamptz >= $1`

	qPlatforms = `SELECT count(*) FROM pqr.platform p
 WHERE p.stripe_customer <> '' AND p.created_at < $2 AND (p.disabled_at IS NULL OR p.disabled_at >= $2)
   AND EXISTS (SELECT 1 FROM pqr.platform_usage u WHERE u.platform_id = p.id AND u.at >= $1 AND u.at < $2)
   AND $3::timestamptz >= $1`
)

// Month is the month starting at from (UTC): its measures as of asOf, which
// is the next month's start for a past month, or now.
type Month struct {
	From, To, AsOf time.Time
}

// MonthOf is the calendar month (UTC) of m, as of the earlier of its end and
// now.
func MonthOf(m, now time.Time) Month {
	m = m.UTC()
	from := time.Date(m.Year(), m.Month(), 1, 0, 0, 0, 0, time.UTC)
	to := from.AddDate(0, 1, 0)
	as := to
	if now.Before(to) {
		as = now.UTC().Truncate(time.Second)
	}
	return Month{From: from, To: to, AsOf: as}
}

// Billing is the billing system's export for the month: one row per
// customer, with the tenant, the status at the month's end, and the
// annualised contract value in US dollars.
type Billing struct {
	Name     string
	SHA256   string
	Paying   int
	ARR      float64
	Problems []string
}

// ReadBilling reads a CSV export with the header
// customer,tenant_id,status,annual_value_usd; a customer counts when its
// status is "active" and its value is positive.
func ReadBilling(name string, r io.Reader) (*Billing, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 16<<20))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	b := &Billing{Name: name, SHA256: hex.EncodeToString(sum[:])}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("billing export: %w", err)
	}
	if len(rows) == 0 || strings.Join(rows[0], ",") != "customer,tenant_id,status,annual_value_usd" {
		return nil, errors.New("billing export: the header must be customer,tenant_id,status,annual_value_usd")
	}
	seen := map[string]bool{}
	for i, r := range rows[1:] {
		v, err := strconv.ParseFloat(strings.TrimSpace(r[3]), 64)
		if err != nil || v < 0 || math.IsInf(v, 0) || math.IsNaN(v) {
			b.Problems = append(b.Problems, fmt.Sprintf("line %d: value %q", i+2, r[3]))
			continue
		}
		if seen[r[0]] {
			b.Problems = append(b.Problems, fmt.Sprintf("line %d: customer %s twice", i+2, r[0]))
			continue
		}
		seen[r[0]] = true
		if strings.TrimSpace(r[2]) == "active" && v > 0 {
			b.Paying++
			b.ARR += v
		}
	}
	return b, nil
}

// Compute reports the month's measures. billing may be nil: customers and
// ARR are then reported as missing.
func Compute(ctx context.Context, db *sql.DB, m Month, billing *Billing, now time.Time) ([]Measure, error) {
	if now.Sub(m.AsOf) > Keep-FreshWithin {
		return nil, fmt.Errorf("measures: as of %s is older than the %d days of raw observations kept; read the recorded month instead",
			m.AsOf.Format(time.RFC3339), int(Keep.Hours()/24))
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	args := []any{m.From, m.To, m.AsOf}
	var sup, fresh, live, reused, requests, graded, platforms float64
	if err := tx.QueryRowContext(ctx, qCoverage, args...).Scan(&sup, &fresh, &live); err != nil {
		return nil, fmt.Errorf("measures: coverage: %w", err)
	}
	if err := tx.QueryRowContext(ctx, qReuse, args...).Scan(&reused, &requests); err != nil {
		return nil, fmt.Errorf("measures: reuse: %w", err)
	}
	if err := tx.QueryRowContext(ctx, qGraded, args...).Scan(&graded); err != nil {
		return nil, fmt.Errorf("measures: graded: %w", err)
	}
	if err := tx.QueryRowContext(ctx, qPlatforms, args...).Scan(&platforms); err != nil {
		return nil, fmt.Errorf("measures: platforms: %w", err)
	}
	pct := func(n, d float64) float64 {
		if d == 0 {
			return 0
		}
		return math.Round(10000*n/d) / 100
	}
	ms := []Measure{
		{Key: "monitored_suppliers", Name: "Monitored suppliers", Definition: "Distinct suppliers with at least one endpoint observed in the last 26 hours",
			Base: "about 8,900", Query: qCoverage, Value: sup, Num: sup, Unit: "count"},
		{Key: "customers", Name: "Customers", Definition: "Paying tenants, from the billing system", Base: "56", Unit: "count"},
		{Key: "arr_usd", Name: "ARR", Definition: "Annualised contract value, from the billing system", Base: "$1.07M", Unit: "usd"},
		{Key: "reuse_rate", Name: "Reuse rate", Definition: "Share of evidence requests in the month answered from evidence already on file, under a grant",
			Base: "35%", Query: qReuse, Num: reused, Den: requests, Value: pct(reused, requests), Unit: "percent"},
		{Key: "graded_reviews", Name: "Graded reviews", Definition: "Grades signed in the month", Base: "about 137", Query: qGraded, Value: graded, Num: graded, Unit: "count"},
		{Key: "platforms_licensed", Name: "Platforms licensed", Definition: "Platforms with an active data licence and a metered request in the month",
			Base: "-", Query: qPlatforms, Value: platforms, Num: platforms, Unit: "count"},
		{Key: "fresh_coverage", Name: "Fresh coverage", Definition: "Share of endpoints observed in the last 26 hours", Base: "99.5%",
			Query: qCoverage, Num: fresh, Den: live, Value: pct(fresh, live), Unit: "percent"},
	}
	for i := range ms {
		ms[i].Source = "query"
		switch ms[i].Key {
		case "customers", "arr_usd":
			if billing == nil {
				ms[i].Missing = "no billing export given (-billing FILE)"
				continue
			}
			ms[i].Source = billing.Name
			ms[i].Query = fmt.Sprintf("billing export %s, sha256 %s: rows with status active and a positive annual_value_usd", billing.Name, billing.SHA256)
			if ms[i].Key == "customers" {
				ms[i].Value, ms[i].Num = float64(billing.Paying), float64(billing.Paying)
			} else {
				ms[i].Value = math.Round(billing.ARR)
			}
		}
	}
	return ms, nil
}

// Record stores the month's measures not yet recorded, and returns which it
// added and which it kept: a recorded value stands (customers and ARR are
// usually added later, from the billing export). A kept value the queries
// no longer reproduce is reported, not changed.
func Record(ctx context.Context, db *sql.DB, m Month, ms []Measure, by string, now time.Time) (added, kept []string, err error) {
	if now.Before(m.To) {
		return nil, nil, fmt.Errorf("measures: %s has not ended", m.From.Format("2006-01"))
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, x := range ms {
		if x.Missing != "" {
			continue
		}
		var num, den any
		if x.Unit != "usd" {
			num = x.Num
		}
		if x.Unit == "percent" {
			den = x.Den
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO pqr.measure_value (month, measure, num, den, value, as_of, source, query_sha256, computed_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (month, measure) DO NOTHING`,
			m.From, x.Key, num, den, x.Value, m.AsOf, x.Source, x.QuerySHA(), by)
		if err != nil {
			return nil, nil, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			added = append(added, x.Key)
			continue
		}
		var v float64
		if err := tx.QueryRowContext(ctx, `SELECT value::float8 FROM pqr.measure_value WHERE month = $1 AND measure = $2`, m.From, x.Key).Scan(&v); err != nil {
			return nil, nil, err
		}
		note := x.Key
		if v != x.Value {
			note = fmt.Sprintf("%s (recorded %v; the query now gives %v)", x.Key, v, x.Value)
		}
		kept = append(kept, note)
	}
	return added, kept, tx.Commit()
}

// qDomains is the monitored suppliers' domains as of the as-of time, so the
// two regions' stacks can be counted together without double counting.
const qDomains = `SELECT DISTINCT s.domain
  FROM pqr.endpoint e
  JOIN pqr.supplier s ON s.id = e.supplier_id
  JOIN pqr.target t ON t.host = e.host AND t.port = e.port AND t.protocol = e.protocol
 WHERE e.created_at <= $1 AND (e.removed_at IS NULL OR e.removed_at > $1)
   AND EXISTS (SELECT 1 FROM pqr.observation o WHERE o.target_id = t.id AND o.at > $1::timestamptz - interval '26 hours' AND o.at <= $1)
 ORDER BY 1`

// Domains lists the monitored suppliers' domains as of the month's as-of
// time.
func Domains(ctx context.Context, db *sql.DB, m Month) ([]string, error) {
	rs, err := db.QueryContext(ctx, qDomains, m.AsOf)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []string
	for rs.Next() {
		var d string
		if err := rs.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rs.Err()
}

// Stored is one recorded value.
type Stored struct {
	Month          time.Time
	Measure        string
	Value          float64
	Num, Den       sql.NullFloat64
	AsOf           time.Time
	Source, SHA256 string
}

// Series reads the recorded months, oldest first.
func Series(ctx context.Context, db *sql.DB) ([]Stored, error) {
	rs, err := db.QueryContext(ctx, `SELECT month, measure, value::float8, num::float8, den::float8, as_of, source, query_sha256
		FROM pqr.measure_value ORDER BY month, measure`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Stored
	for rs.Next() {
		var s Stored
		if err := rs.Scan(&s.Month, &s.Measure, &s.Value, &s.Num, &s.Den, &s.AsOf, &s.Source, &s.SHA256); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rs.Err()
}
