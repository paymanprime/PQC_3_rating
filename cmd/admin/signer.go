package main

import (
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/grading"
)

// signerCmd: the second signer's qualification (Stage 7 plan, "The second
// signer"; Q-1, X-08).
//
//	admin signer open -trainee EMAIL -signer EMAIL -by WHO [-from 2028-07-03] [-until 2028-09-29] [-rate 0.30]
//	admin signer status
//	admin signer check ID                       the rule on the pairs so far
//	admin signer pairs ID                       the pairs, as CSV, for a second person to re-run the rule
//	admin signer decide -by WHO [-close] ID     qualified if the rule passes; -close records a failure after the period
//	admin signer extend -until DATE ID
//	admin signer withdraw -trainee EMAIL -reason TEXT
func signerCmd(ctx context.Context, db *sql.DB, args []string) error {
	usage := errors.New("signer open -trainee EMAIL -signer EMAIL -by WHO [-from DATE] [-until DATE] [-rate 0.30] | signer status | signer check ID | " +
		"signer pairs ID | signer decide -by WHO [-close] ID | signer extend -until DATE ID | signer withdraw -trainee EMAIL -reason TEXT")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("signer "+args[0], flag.ContinueOnError)
	trainee := fs.String("trainee", "", "the trainee's staff e-mail")
	signer := fs.String("signer", "", "the first signer's staff e-mail")
	by := fs.String("by", "", "who")
	from := fs.String("from", time.Now().UTC().Format("2006-01-02"), "the first day")
	until := fs.String("until", "", "the last day")
	rate := fs.Float64("rate", grading.TrainingRate, "the share of the trainee's grades the first signer re-grades blind")
	closeIt := fs.Bool("close", false, "after the period: record that the rule did not pass")
	reason := fs.String("reason", "", "one line")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	day := func(s string) (time.Time, error) {
		d, err := time.Parse("2006-01-02", s)
		if err != nil {
			return d, fmt.Errorf("a date such as 2028-09-29, not %q", s)
		}
		return d, nil
	}
	id := fs.Arg(0)
	find := func() (grading.Qualification, error) {
		qs, err := grading.Qualifications(ctx, db)
		if err != nil {
			return grading.Qualification{}, err
		}
		for _, q := range qs {
			if q.ID == id {
				return q, nil
			}
		}
		return grading.Qualification{}, fmt.Errorf("no qualification %q", id)
	}
	switch args[0] {
	case "open":
		if *trainee == "" || *signer == "" || *by == "" || *until == "" {
			return usage
		}
		f, err := day(*from)
		if err != nil {
			return err
		}
		u, err := day(*until)
		if err != nil {
			return err
		}
		id, err := grading.OpenQualification(ctx, db, *trainee, *signer, f, u, *rate, *by)
		if err != nil {
			return err
		}
		fmt.Printf("qualification %s: %s, re-graded blind by %s, %s to %s, %.0f%% sampled\n", id, *trainee, *signer, *from, *until, *rate*100)
		return nil
	case "status":
		qs, err := grading.Qualifications(ctx, db)
		if err != nil {
			return err
		}
		fmt.Printf("%-36s %-28s %-28s %-10s %-10s %-13s %s\n", "ID", "TRAINEE", "SIGNER", "OPENED", "CLOSES", "STATE", "PROGRESS")
		for _, q := range qs {
			prog := "-"
			if d := q.Decision; d != nil || q.Progress != nil {
				if d == nil {
					d = q.Progress
				}
				prog = fmt.Sprintf("%d pairs over %d weeks; lower bounds %.3f and %.3f; %s", d.Pairs, d.Weeks, d.LRubric, d.LGrade, passes(*d))
			}
			fmt.Printf("%-36s %-28s %-28s %-10s %-10s %-13s %s\n", q.ID, q.Trainee, q.Signer, q.Opened.Format("2006-01-02"), q.Closes.Format("2006-01-02"), q.State, prog)
		}
		return nil
	case "check":
		q, err := find()
		if err != nil {
			return err
		}
		d, err := grading.CheckQualification(ctx, db, id)
		if err != nil {
			return err
		}
		fmt.Print(grading.DescribeDecision(q, d))
		return nil
	case "pairs":
		ps, err := grading.QualificationPairs(ctx, db, id)
		if err != nil {
			return err
		}
		w := csv.NewWriter(os.Stdout)
		_ = w.Write([]string{"pair", "week", "trainee_rubric", "trainee_grade", "signer_rubric", "signer_grade", "band_moving"})
		for _, p := range ps {
			_ = w.Write([]string{p.ID, strconv.Itoa(p.Week), strconv.Itoa(p.Trainee), strconv.Itoa(p.TraineeGr), strconv.Itoa(p.Signer),
				strconv.Itoa(p.SignerGr), strconv.FormatBool(p.BandMoving)})
		}
		w.Flush()
		fmt.Fprintf(os.Stderr, "seed %d (grading.Seed of the ID)\n", grading.Seed(id))
		return w.Error()
	case "decide":
		if *by == "" || id == "" {
			return usage
		}
		q, err := find()
		if err != nil {
			return err
		}
		d, state, err := grading.DecideQualification(ctx, db, id, *by, time.Now().UTC(), *closeIt)
		fmt.Print(grading.DescribeDecision(q, d))
		if err != nil {
			return err
		}
		fmt.Printf("\nRecorded: %s is %s (by %s).\n", q.Trainee, strings.ReplaceAll(state, "_", " "), *by)
		return nil
	case "extend":
		if *until == "" || id == "" {
			return usage
		}
		u, err := day(*until)
		if err != nil {
			return err
		}
		if err := grading.ExtendQualification(ctx, db, id, u); err != nil {
			return err
		}
		fmt.Printf("qualification %s extended to %s\n", id, *until)
		return nil
	case "withdraw":
		if *trainee == "" || *reason == "" {
			return usage
		}
		if err := grading.WithdrawSigner(ctx, db, *trainee, *reason); err != nil {
			return err
		}
		fmt.Printf("%s no longer signs\n", *trainee)
		return nil
	}
	return usage
}

func passes(d grading.Decision) string {
	if d.Qualified {
		return "passes"
	}
	return "not yet: " + strings.Join(d.Reasons, "; ")
}
