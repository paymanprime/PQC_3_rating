package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/ctingest"
)

// ctCmd: direct CT ingestion (Stage 7 plan, "Reading CT logs directly").
//
//	admin ct log add -name NAME -url https://LOG/PREFIX -by WHO [-names auto|yes|no]
//	admin ct log off -name NAME -by WHO
//	admin ct logs
//	admin ct decision [-as-of 2028-09-29]     exit 0: ingestion may replace the API
func ctCmd(ctx context.Context, db *sql.DB, args []string) error {
	usage := errors.New("ct log add -name NAME -url URL -by WHO [-names auto|yes|no] | ct log off -name NAME -by WHO | ct logs | ct decision [-as-of DATE]")
	if len(args) == 0 {
		return usage
	}
	switch {
	case len(args) >= 2 && args[0] == "log" && (args[1] == "add" || args[1] == "off"):
		fs := flag.NewFlagSet("ct log", flag.ContinueOnError)
		name := fs.String("name", "", "the log's name, as the log list gives it")
		url := fs.String("url", "", "the log's monitoring prefix (https)")
		by := fs.String("by", "", "who")
		names := fs.String("names", "auto", "names tiles: auto (try them), yes, or no")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if *name == "" || *by == "" || (args[1] == "add" && !strings.HasPrefix(*url, "https://")) {
			return usage
		}
		var res sql.Result
		var err error
		if args[1] == "add" {
			res, err = db.ExecContext(ctx, `INSERT INTO pqr.ct_log (name, url, names, created_by) VALUES ($1, $2, $3, $4)
				ON CONFLICT (name) DO UPDATE SET state = 'active', url = excluded.url, names = excluded.names`, *name, strings.TrimSuffix(*url, "/"), *names, *by)
		} else {
			res, err = db.ExecContext(ctx, `UPDATE pqr.ct_log SET state = 'off' WHERE name = $1`, *name)
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("no log %s", *name)
		}
		fmt.Printf("ct log %s %s (by %s)\n", args[1], *name, *by)
		return nil
	case args[0] == "logs":
		rs, err := db.QueryContext(ctx, `SELECT name, state, names, coalesce(position, -1), coalesce(tree_size, -1), checked_at, started_at, bytes, last_error
			FROM pqr.ct_log ORDER BY name`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var name, state, names, lastErr string
			var pos, size, bytes int64
			var checked, started sql.NullTime
			if err := rs.Scan(&name, &state, &names, &pos, &size, &checked, &started, &bytes, &lastErr); err != nil {
				return err
			}
			fmt.Printf("%-24s %-6s names=%-4s position %d of %d (behind %d), %.1f GB read, checked %s, since %s %s\n", name, state, names, pos, size, size-pos,
				float64(bytes)/1e9, checked.Time.UTC().Format(time.RFC3339), started.Time.UTC().Format("2006-01-02"), lastErr)
		}
		return rs.Err()
	case args[0] == "decision":
		fs := flag.NewFlagSet("ct decision", flag.ContinueOnError)
		asOfS := fs.String("as-of", time.Now().UTC().Format("2006-01-02"), "the decision's date")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		asOf, err := time.Parse("2006-01-02", *asOfS)
		if err != nil {
			return usage
		}
		d, err := ctingest.Decide(ctx, db, asOf.Add(24*time.Hour-time.Second))
		if err != nil {
			return err
		}
		fmt.Printf("CT decision as of %s: shadow since %s; %d domains compared on %d days; the API found %d names, ingestion had %d.\n%s\n",
			asOf.Format("2 January 2006"), d.ShadowSince.UTC().Format("2 January 2006"), d.Domains, d.Days, d.APINames, d.Found, d.Why)
		for _, m := range d.Missing {
			fmt.Println("  missed:", m)
		}
		if !d.Replace {
			os.Exit(1)
		}
		fmt.Println("Ingestion may replace the API: set ct_source to \"both\" (keeping a small plan for history) or \"ingest\" (admin flag set ct_source).")
		return nil
	}
	return usage
}
