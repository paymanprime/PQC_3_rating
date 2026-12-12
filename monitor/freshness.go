package monitor

import (
	"context"
	"database/sql"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Freshness (Stage 6, G-1 and X-11): at about 4,000 suppliers, 99.5% of the
// endpoints we monitor must have been observed within the last 26 hours.
// The hourly job reports the share, and how many suppliers are monitored.
const (
	KindFreshness   = "freshness"
	FreshWithin     = 26 * time.Hour
	FreshnessTarget = 99.5 // percent
)

// Freshness is one reading.
type Freshness struct {
	Wanted, Fresh, Suppliers int64
}

// Percent is the share of wanted targets observed within FreshWithin.
func (f Freshness) Percent() float64 {
	if f.Wanted == 0 {
		return 100
	}
	return 100 * float64(f.Fresh) / float64(f.Wanted)
}

// ReadFreshness reads it now, as the service.
func (d *Deps) ReadFreshness(ctx context.Context) (Freshness, error) {
	var f Freshness
	err := tenancy.Tx(ctx, d.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT wanted, fresh, suppliers FROM pqr.freshness($1::interval)`,
			FreshWithin.String()).Scan(&f.Wanted, &f.Fresh, &f.Suppliers)
	})
	return f, err
}

func (d *Deps) freshness(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	f, err := d.ReadFreshness(ctx)
	if err != nil {
		return err
	}
	if d.Metric != nil {
		d.Metric(ctx, "ObservedWithin26hPercent", f.Percent())
		d.Metric(ctx, "EndpointsMonitored", float64(f.Wanted))
		d.Metric(ctx, "SuppliersMonitored", float64(f.Suppliers))
	}
	// Stage 7: freshness by region, on the TLS endpoints every region
	// probes daily; each region alarms on its own.
	rs, err := d.ReadRegionFreshness(ctx)
	if err != nil {
		return err
	}
	if d.RegionMetric != nil {
		for _, r := range rs {
			d.RegionMetric(ctx, "RegionObservedWithin26hPercent", r.Region, r.Percent())
		}
	}
	// Stage 7: observations' day partitions. Fewer than three days ahead,
	// or an old day held without its rollup, alarms.
	ahead, held, err := d.PartitionHealth(ctx)
	if err != nil {
		return err
	}
	if d.Metric != nil {
		d.Metric(ctx, "ObservationDaysAhead", float64(ahead))
		d.Metric(ctx, "ObservationDaysHeld", float64(held))
	}
	return nil
}

// RegionFreshness is one probe region's reading.
type RegionFreshness struct {
	Region string
	Freshness
}

// ReadRegionFreshness reads each region's share of the TLS endpoints
// observed from it within FreshWithin.
func (d *Deps) ReadRegionFreshness(ctx context.Context) ([]RegionFreshness, error) {
	var out []RegionFreshness
	err := service(ctx, d.DB, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT region, wanted, fresh FROM pqr.freshness_by_region($1::interval)`, FreshWithin.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RegionFreshness
			if err := rows.Scan(&r.Region, &r.Wanted, &r.Fresh); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// PartitionHealth counts the days ahead that have a partition, and the old
// days held because a day they hold has no rollup.
func (d *Deps) PartitionHealth(ctx context.Context) (ahead, held int, err error) {
	err = service(ctx, d.DB, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT days_ahead, held FROM pqr.observation_partition_health((now() AT TIME ZONE 'UTC')::date)`).Scan(&ahead, &held)
	})
	return ahead, held, err
}
