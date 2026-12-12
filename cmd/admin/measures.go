package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/tools/measures"
)

// measuresCmd: the month-24 measures (Stage 7 plan, "Month-24 measures and
// the funding decision"; X-12).
//
//	admin measures [-month 2028-10] [-billing FILE] [-queries]   compute and print, with each query's hash (or the query)
//	admin measures record [-month 2028-10] [-billing FILE] -by WHO   record a month that has ended (scheduled on the 1st)
//	admin measures series                                         the recorded months
//	admin measures domains [-month 2028-10]                       the monitored suppliers' domains, to count two stacks together
func measuresCmd(ctx context.Context, db *sql.DB, args []string) error {
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	now := time.Now().UTC()
	fs := flag.NewFlagSet("measures", flag.ContinueOnError)
	month := fs.String("month", "", "the month (YYYY-MM); default this month, or last month for record")
	billing := fs.String("billing", "", "the billing system's export for the month (CSV: customer,tenant_id,status,annual_value_usd)")
	queries := fs.Bool("queries", false, "print each query in full")
	by := fs.String("by", "", "who")
	if err := fs.Parse(args); err != nil {
		return err
	}
	m := measures.MonthOf(now, now)
	if sub == "record" {
		m = measures.MonthOf(now.AddDate(0, -1, 0), now)
	}
	if *month != "" {
		t, err := time.Parse("2006-01", *month)
		if err != nil {
			return errors.New("-month is YYYY-MM")
		}
		m = measures.MonthOf(t, now)
	}
	var bill *measures.Billing
	if *billing != "" {
		f, err := os.Open(*billing)
		if err != nil {
			return err
		}
		defer f.Close()
		if bill, err = measures.ReadBilling(filepath.Base(*billing), f); err != nil {
			return err
		}
		for _, p := range bill.Problems {
			fmt.Fprintln(os.Stderr, "billing export:", p)
		}
	}
	switch sub {
	case "series":
		ss, err := measures.Series(ctx, db)
		if err != nil {
			return err
		}
		fmt.Printf("%-8s %-20s %14s %10s %10s  %-20s %s\n", "MONTH", "MEASURE", "VALUE", "NUM", "DEN", "AS OF", "SOURCE")
		for _, s := range ss {
			num, den := "", ""
			if s.Num.Valid {
				num = fmt.Sprint(s.Num.Float64)
			}
			if s.Den.Valid {
				den = fmt.Sprint(s.Den.Float64)
			}
			fmt.Printf("%-8s %-20s %14v %10s %10s  %-20s %s\n", s.Month.Format("2006-01"), s.Measure, s.Value, num, den, s.AsOf.Format(time.RFC3339), s.Source)
		}
		return nil
	case "domains":
		ds, err := measures.Domains(ctx, db, m)
		if err != nil {
			return err
		}
		fmt.Println(strings.Join(ds, "\n"))
		fmt.Fprintf(os.Stderr, "%d monitored suppliers as of %s\n", len(ds), m.AsOf.Format(time.RFC3339))
		return nil
	case "", "record":
	default:
		return errors.New("measures [-month YYYY-MM] [-billing FILE] [-queries] | measures record [-month YYYY-MM] [-billing FILE] -by WHO | measures series | measures domains [-month YYYY-MM]")
	}
	ms, err := measures.Compute(ctx, db, m, bill, now)
	if err != nil {
		return err
	}
	fmt.Printf("Measures for %s, as of %s\n\n", m.From.Format("January 2006"), m.AsOf.Format(time.RFC3339))
	for _, x := range ms {
		val := x.Format()
		if x.Missing != "" {
			val = "- (" + x.Missing + ")"
		}
		fmt.Printf("%-20s %-26s base case %-12s %s\n", x.Name, val, x.Base, x.Definition)
		if *queries {
			fmt.Printf("\n%s\n\n", x.Query)
		} else if x.Query != "" {
			fmt.Printf("%-20s query sha256 %s\n", "", x.QuerySHA())
		}
	}
	if sub != "record" {
		return nil
	}
	if *by == "" {
		return errors.New("record needs -by WHO")
	}
	added, kept, err := measures.Record(ctx, db, m, ms, *by, now)
	if err != nil {
		return err
	}
	fmt.Printf("\nRecorded %s: %s", m.From.Format("2006-01"), strings.Join(added, ", "))
	if len(kept) > 0 {
		fmt.Printf("; kept as recorded: %s", strings.Join(kept, ", "))
	}
	fmt.Println()
	return nil
}
