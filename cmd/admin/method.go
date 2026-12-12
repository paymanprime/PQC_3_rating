package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/paymanprime/rating_pqc/internal/tools/files"
	"github.com/paymanprime/rating_pqc/internal/tools/validation"
	"github.com/paymanprime/rating_pqc/ratings"
)

// methodCmd: "admin method11 notify -in notices.json -by WHO" queues the
// buyers' notices and the suppliers' letters from the back-test's notice
// list (Stage 5 plan, "Notice procedure", 1 June). The dates in force come
// from the global flags (admin flag set method11_notice / method11_from).
// "admin method13 notify" does the same for method 1.3 (Stage 7, 1 August),
// from method13_notice and method13_from; each letter says what would
// change the rating back.
func methodCmd(ctx context.Context, db *sql.DB, cmd string, args []string) error {
	version := map[string]string{"method11": "1.1.0", "method13": "1.3.0"}[cmd]
	usage := errors.New(cmd + " notify -in FILE -by WHO")
	if len(args) == 0 || args[0] != "notify" || version == "" {
		return usage
	}
	fs := flag.NewFlagSet(cmd+" notify", flag.ContinueOnError)
	in := fs.String("in", "", "the notice list from admin backtest -notices")
	by := fs.String("by", "", "who sends it")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *in == "" || *by == "" {
		return usage
	}
	sch, err := ratings.ReadScheduleOf(ctx, db, cmd)
	if err != nil {
		return err
	}
	if sch.From.IsZero() || sch.Notice.IsZero() {
		return fmt.Errorf("set %s_notice and %s_from first (admin flag set)", cmd, cmd)
	}
	if d := time.Until(sch.From); d < 30*24*time.Hour-time.Hour {
		return fmt.Errorf("method %s comes into force in %v: the notice must be at least 30 days ahead", version, d.Round(time.Hour))
	}
	var notices []validation.Notice
	if err := files.Default.ReadJSON(ctx, *in, &notices); err != nil {
		return err
	}
	byTenant := map[string][]ratings.NoticeItem{}
	for _, n := range notices {
		byTenant[n.Tenant] = append(byTenant[n.Tenant], ratings.NoticeItem{Supplier: n.Supplier, Name: n.Name, FromScore: n.From, FromBand: n.FromBand,
			ToScore: n.ToScore, ToBand: n.ToBand, Findings: n.Findings})
	}
	queued, err := ratings.QueueNotices(ctx, db, version, sch.From, byTenant)
	if err != nil {
		return err
	}
	fmt.Printf("%s notify: %d buyers, %d notices and letters queued (by %s)\n", cmd, len(byTenant), queued, *by)
	return nil
}
