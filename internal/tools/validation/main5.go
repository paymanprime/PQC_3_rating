package validation

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/internal/tools/files"
	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/score"
)

const usageBacktest = `usage:
  admin backtest -as-of 2027-04-30 [-method 1.1|1.3] [-b 5000] [-synthetic] -out FILE [-notices FILE]
The back-test of method 1.1 (Stage 5) or 1.3 (Stage 7, from the 30 June
2028 snapshot) on the portfolio frozen at the date (each buyer's latest
rating made on or before it, under its own profile, custom ones included).
-notices writes the notice list for "admin method11 notify" or "admin
method13 notify". -synthetic runs on the synthetic portfolio instead. Exit
codes: 0 pass; 1 a zone or channel signed with a current algorithm lowers a
score, or 1.3's back-test finds 1.1 changed; 2 usage; 3 error.`

// MainBacktest runs "admin backtest".
func MainBacktest(args []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
	defer cancel()
	fs := flag.NewFlagSet("backtest", flag.ContinueOnError)
	asOfS := fs.String("as-of", "", "the frozen portfolio's date (UTC, end of day)")
	b := fs.Int("b", 5000, "bootstrap resamples")
	synthetic := fs.Bool("synthetic", false, "the synthetic portfolio only")
	out := fs.String("out", "-", "the report (Markdown)")
	notices := fs.String("notices", "", "the notice list (JSON)")
	method := fs.String("method", "1.1", "the method under test: 1.1 (Stage 5) or 1.3 (Stage 7)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, usageBacktest)
		return 2
	}
	asOf, err := time.Parse("2006-01-02", *asOfS)
	if err != nil {
		fmt.Fprintln(os.Stderr, "-as-of must be a date such as 2027-04-30")
		return 2
	}
	asOf = asOf.Add(24*time.Hour - time.Nanosecond)
	if *method != "1.1" && *method != "1.3" {
		fmt.Fprintln(os.Stderr, "-method is 1.1 or 1.3")
		return 2
	}
	var port []Rated
	syn := 0
	var db *sql.DB
	if *synthetic {
		port = Portfolio11(300, 2027, asOf)
		if *method == "1.3" {
			port = Portfolio13(300, 2028, asOf)
		}
		syn = len(port)
	} else {
		var err error
		db, err = Opener(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		defer db.Close()
		if port, err = FrozenPortfolio(ctx, db, asOf); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
	}
	var r interface {
		Markdown() string
		Pass() bool
	}
	var list []Notice
	if *method == "1.3" {
		prof := func(x Rated) (*score.Profile, error) {
			if db == nil || x.Hash == "" {
				return score.LookupProfile(x.Profile)
			}
			return profileadmin.LoadRated(ctx, db, x.Profile, x.Hash)
		}
		r13, err := Backtest13(port, syn, *b, prof)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		r, list = r13, r13.Notices
	} else {
		r11, err := Backtest(port, syn, *b)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		r, list = r11, r11.Notices
	}
	if err := files.Default.Write(ctx, *out, "text/markdown", []byte(r.Markdown())); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	if *notices != "" {
		body, _ := json.MarshalIndent(list, "", "  ")
		if err := files.Default.Write(ctx, *notices, "application/json", body); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
	}
	fmt.Fprintf(os.Stderr, "backtest %s: %d ratings, %d notices, pass %v\n", *method, len(port), len(list), r.Pass())
	if !r.Pass() {
		return 1
	}
	return 0
}
