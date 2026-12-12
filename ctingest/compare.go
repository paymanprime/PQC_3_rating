package ctingest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/discovery"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Window is what the comparison and the decision look back over (Stage 7
// plan: "if ingestion finds at least everything the API found in the last
// 30 days, the API is cancelled"). Settle is how long a certificate may
// take to reach a log and our reading of it.
const (
	Window = 30 * 24 * time.Hour
	Settle = 36 * time.Hour
	// Shadow is how long ingestion must have run before a decision.
	Shadow = 60 * 24 * time.Hour
	// Sample is how many monitored domains are asked of the API each day,
	// each at most once in the window.
	Sample = 100
)

// Comparer runs the shadow comparison.
type Comparer struct {
	DB *sql.DB
	// API is the certificate-search API, through the shared cache.
	API    discovery.CT
	Sample int
	// Budget is the hourly whole-domain query budget the comparison may
	// draw on (discovery.Reserve); 0 reserves nothing.
	Budget int
	Now    func() time.Time
	Metric func(ctx context.Context, name string, v float64)
	Log    *slog.Logger
}

func (c *Comparer) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// CompareStats is one day's comparison.
type CompareStats struct {
	Domains, APINames, Found, Missing, Extra int
	Skipped                                  string
}

// Run compares today's sample.
func (c *Comparer) Run(ctx context.Context) (CompareStats, error) {
	var st CompareStats
	if c.API == nil {
		st.Skipped = "no certificate-search API"
		return st, nil
	}
	now := c.now().UTC()
	day := now.Truncate(24 * time.Hour)
	var started sql.NullTime
	type dom struct{ domain, supplier string }
	var doms []dom
	n := c.Sample
	if n == 0 {
		n = Sample
	}
	err := tenancy.Tx(ctx, c.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT min(started_at) FROM pqr.ct_log WHERE state = 'active'`).Scan(&started); err != nil {
			return err
		}
		rs, err := tx.QueryContext(ctx, `SELECT d.domain, d.supplier_id::text FROM pqr.ct_domains() d
			WHERE NOT EXISTS (SELECT 1 FROM pqr.ct_compare c WHERE c.domain = d.domain AND c.day > $1::date - 30)
			ORDER BY md5(d.domain || $1::date::text) LIMIT $2`, day, n)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var d dom
			if err := rs.Scan(&d.domain, &d.supplier); err != nil {
				return err
			}
			doms = append(doms, d)
		}
		return rs.Err()
	})
	if err != nil {
		return st, err
	}
	if !started.Valid || now.Sub(started.Time) < 2*Settle {
		st.Skipped = "ingestion has not run long enough to compare"
		return st, nil
	}
	since := now.Add(-Window)
	if started.Time.After(since) {
		since = started.Time
	}
	until := now.Add(-Settle)
	for _, d := range doms {
		if c.Budget > 0 {
			cached, err := discovery.IsCached(ctx, c.DB, d.domain)
			if err != nil {
				return st, err
			}
			if !cached {
				ok, err := discovery.Reserve(ctx, c.DB, discovery.BudgetWhole, discovery.PagesPerDomain, c.Budget)
				if err != nil {
					return st, err
				}
				if !ok {
					st.Skipped = "the hour's query budget is spent"
					break
				}
			}
		}
		res, err := c.API.Domain(ctx, d.domain)
		if err != nil {
			c.log().Warn("CT comparison: the API failed", "domain", d.domain, "err", err)
			continue
		}
		api := map[string]bool{}
		for _, is := range res.Issuances {
			if is.NotBefore.Before(since) || is.NotBefore.After(until) {
				continue
			}
			for _, nm := range is.DNSNames {
				if h, ok := normalize(nm); ok && (h == d.domain || strings.HasSuffix(h, "."+d.domain)) {
					api[h] = true
				}
			}
		}
		err = tenancy.Tx(ctx, c.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			rs, err := tx.QueryContext(ctx, `SELECT host, entry_time >= $2 FROM pqr.ct_found WHERE supplier_id = $1`, d.supplier, since.Add(-Settle))
			if err != nil {
				return err
			}
			ours, recent := map[string]bool{}, map[string]bool{}
			for rs.Next() {
				var h string
				var r bool
				if err := rs.Scan(&h, &r); err != nil {
					rs.Close()
					return err
				}
				ours[h] = true
				if r {
					recent[h] = true
				}
			}
			rs.Close()
			missing := []string{}
			found := 0
			for h := range api {
				if ours[h] {
					found++
				} else {
					missing = append(missing, h)
				}
			}
			sort.Strings(missing)
			extra := 0
			for h := range recent {
				if !api[h] {
					extra++
				}
			}
			if len(missing) > 50 {
				missing = missing[:50]
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO pqr.ct_compare (day, domain, supplier_id, api_names, found, missing, extra, since)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (day, domain) DO NOTHING`,
				day, d.domain, d.supplier, len(api), found, pq.Array(missing), extra, since)
			st.Domains++
			st.APINames += len(api)
			st.Found += found
			st.Missing += len(api) - found
			st.Extra += extra
			return err
		})
		if err != nil {
			return st, err
		}
	}
	if c.Metric != nil {
		c.Metric(ctx, "CTCompareMissing", float64(st.Missing))
		c.Metric(ctx, "CTCompareDomains", float64(st.Domains))
	}
	c.log().Info("CT shadow comparison", "domains", st.Domains, "api_names", st.APINames, "found", st.Found, "missing", st.Missing, "extra", st.Extra, "skipped", st.Skipped)
	return st, nil
}

func (c *Comparer) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

// Decision is what the comparisons say on a day (X-06).
type Decision struct {
	AsOf                     time.Time
	ShadowSince              time.Time // ingestion began
	Days                     int       // days with comparisons in the window
	Domains, APINames, Found int
	Missing                  []string // domain: name, the API's names ingestion did not have
	Replace                  bool
	Why                      string
}

// Decide reads the last Window of comparisons: the API may be cancelled
// only after Shadow of ingestion, if ingestion had everything the API found.
func Decide(ctx context.Context, db *sql.DB, asOf time.Time) (*Decision, error) {
	d := &Decision{AsOf: asOf}
	err := tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var started sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT min(started_at) FROM pqr.ct_log`).Scan(&started); err != nil {
			return err
		}
		if !started.Valid {
			return errors.New("no log has been read")
		}
		d.ShadowSince = started.Time
		rs, err := tx.QueryContext(ctx, `SELECT day, domain, api_names, found, missing FROM pqr.ct_compare
			WHERE day > $1::date - 30 AND day <= $1::date ORDER BY day, domain`, asOf)
		if err != nil {
			return err
		}
		defer rs.Close()
		days := map[string]bool{}
		for rs.Next() {
			var day time.Time
			var domain string
			var api, found int
			var missing []string
			if err := rs.Scan(&day, &domain, &api, &found, pq.Array(&missing)); err != nil {
				return err
			}
			days[day.Format("2006-01-02")] = true
			d.Domains++
			d.APINames += api
			d.Found += found
			for _, m := range missing {
				d.Missing = append(d.Missing, domain+": "+m)
			}
		}
		d.Days = len(days)
		return rs.Err()
	})
	if err != nil {
		return nil, err
	}
	switch {
	case asOf.Sub(d.ShadowSince) < Shadow:
		d.Why = fmt.Sprintf("ingestion has run %d days; the decision needs %d", int(asOf.Sub(d.ShadowSince).Hours()/24), int(Shadow.Hours()/24))
	case d.Domains == 0:
		d.Why = "no comparisons in the last 30 days"
	case len(d.Missing) > 0:
		d.Why = fmt.Sprintf("ingestion missed %d of %d names the API found in the last 30 days: keep the API and investigate by log and entry type", len(d.Missing), d.APINames)
	default:
		d.Replace = true
		d.Why = fmt.Sprintf("ingestion had all %d names the API found for %d domains in the last 30 days", d.APINames, d.Domains)
	}
	return d, nil
}
