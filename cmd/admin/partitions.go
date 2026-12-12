package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/internal/tools/partitions"
)

// partitionsCmd: observations' day partitions (Stage 7 plan, "Partitions and
// retention"). "run" is the daily scheduled task; "plan" shows what it would do.
//
//	admin partitions plan [-today 2028-07-04] [-ahead 7] [-keep 90]
//	admin partitions run  [-today 2028-07-04] [-ahead 7] [-keep 90]
func partitionsCmd(ctx context.Context, db *sql.DB, args []string) error {
	if len(args) == 0 || (args[0] != "plan" && args[0] != "run") {
		return errors.New("partitions plan|run [-today DATE] [-ahead 7] [-keep 90]")
	}
	fs := flag.NewFlagSet("partitions", flag.ContinueOnError)
	todayS := fs.String("today", time.Now().UTC().Format("2006-01-02"), "the day to plan for (UTC)")
	ahead := fs.Int("ahead", partitions.Ahead, "days of partitions to keep ready ahead")
	keep := fs.Int("keep", partitions.Keep, "days of raw observations kept")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	today, err := time.Parse("2006-01-02", *todayS)
	if err != nil {
		return errors.New("-today is a date such as 2028-07-04")
	}
	if *keep < 30 || *ahead < 3 {
		return errors.New("keep at least 30 days, and at least 3 ahead")
	}
	if args[0] == "plan" {
		plan, err := partitions.Plan(ctx, db, today, *ahead, *keep)
		if err != nil {
			return err
		}
		for _, a := range plan {
			fmt.Printf("%-15s %-24s %s\n", a.Action, a.Part, a.Day.UTC().Format("2006-01-02"))
		}
		return nil
	}
	r, err := partitions.Run(ctx, db, today, *ahead, *keep, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	fmt.Printf("partitions %s: %d created, %d days rolled up (%d observations), %d detached and dropped, %d held\n",
		today.Format("2006-01-02"), len(r.Created), len(r.Rolled), r.Rows, len(r.Detached), len(r.Held))
	if err != nil {
		return err
	}
	if len(r.Held) > 0 {
		return fmt.Errorf("held without a rollup: %v", r.Held)
	}
	return nil
}
