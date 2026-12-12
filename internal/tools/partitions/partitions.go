// Package partitions runs the daily maintenance of observations' day
// partitions (Stage 7 plan, "Partitions and retention"; D-1): create seven
// days ahead, roll up the days that need it, and detach and drop the
// partitions past 90 days whose every day is rolled up; hold the rest.
// The database plans (pqr.observation_plan); this runs each statement,
// because DETACH PARTITION ... CONCURRENTLY cannot run inside a function
// or a transaction. It runs as the "admin partitions run" task, whose
// role may act as pqr_owner.
package partitions

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"
)

// Defaults: the plan's seven days ahead and 90 days kept.
const (
	Ahead = 7
	Keep  = 90
)

// Action is one line of the plan.
type Action struct {
	Action, Part string
	Day          time.Time
}

// Report is what a run did.
type Report struct {
	Created, Rolled, Detached, Held []string
	Rows                            int64
}

var partRE = regexp.MustCompile(`^observation_([0-9]{8}|archive)$`)

// Plan reads the database's plan for today.
func Plan(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, today time.Time, ahead, keep int) ([]Action, error) {
	rs, err := q.QueryContext(ctx, `SELECT action, part, day FROM pqr.observation_plan($1::date, $2, $3)`, today.UTC().Format("2006-01-02"), ahead, keep)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Action
	for rs.Next() {
		var a Action
		if err := rs.Scan(&a.Action, &a.Part, &a.Day); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rs.Err()
}

// Run carries out today's plan on one connection acting as pqr_owner.
func Run(ctx context.Context, db *sql.DB, today time.Time, ahead, keep int, log *slog.Logger) (Report, error) {
	if log == nil {
		log = slog.Default()
	}
	var r Report
	conn, err := db.Conn(ctx)
	if err != nil {
		return r, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SET ROLE pqr_owner`); err != nil {
		return r, err
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), `RESET ROLE`) }()
	plan, err := Plan(ctx, conn, today, ahead, keep)
	if err != nil {
		return r, err
	}
	// Create first, then roll up; a detach reads the plan again, so a day
	// rolled up in this run counts.
	for _, a := range plan {
		day := a.Day.UTC().Format("2006-01-02")
		switch a.Action {
		case "create":
			if _, err := conn.ExecContext(ctx, `SELECT pqr.observation_ensure_day($1::date)`, day); err != nil {
				return r, fmt.Errorf("create %s: %w", a.Part, err)
			}
			r.Created = append(r.Created, a.Part)
		case "rollup":
			var n int64
			if err := conn.QueryRowContext(ctx, `SELECT pqr.observation_rollup_day($1::date)`, day).Scan(&n); err != nil {
				return r, fmt.Errorf("roll up %s: %w", day, err)
			}
			r.Rolled = append(r.Rolled, day)
			r.Rows += n
		}
	}
	plan, err = Plan(ctx, conn, today, ahead, keep)
	if err != nil {
		return r, err
	}
	for _, a := range plan {
		switch a.Action {
		case "hold-no-rollup":
			r.Held = append(r.Held, a.Part)
			log.Warn("partition held: a day it holds has no rollup", "part", a.Part)
		case "detach":
			if !partRE.MatchString(a.Part) {
				return r, fmt.Errorf("refusing to detach %q", a.Part)
			}
			if err := detach(ctx, conn, a.Part); err != nil {
				return r, err
			}
			r.Detached = append(r.Detached, a.Part)
			log.Info("partition detached and dropped", "part", a.Part)
		}
	}
	return r, nil
}

func detach(ctx context.Context, conn *sql.Conn, part string) error {
	_, err := conn.ExecContext(ctx, `ALTER TABLE pqr.observation DETACH PARTITION pqr.`+part+` CONCURRENTLY`)
	if err != nil && strings.Contains(err.Error(), "pending detach") {
		// A detach that was interrupted: finish it.
		_, err = conn.ExecContext(ctx, `ALTER TABLE pqr.observation DETACH PARTITION pqr.`+part+` FINALIZE`)
	}
	if err != nil {
		return fmt.Errorf("detach %s: %w", part, err)
	}
	if _, err := conn.ExecContext(ctx, `DROP TABLE pqr.`+part); err != nil {
		return fmt.Errorf("drop %s: %w", part, err)
	}
	if part == "observation_archive" {
		if _, err := conn.ExecContext(ctx, `DELETE FROM pqr.observation_archive_span`); err != nil {
			return err
		}
	}
	return nil
}
