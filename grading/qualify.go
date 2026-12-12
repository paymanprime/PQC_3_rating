package grading

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/tenancy"
)

// Qualification is one trainee's period (pqr.signer_qualification).
type Qualification struct {
	ID, Trainee, Signer string
	Opened, Closes      time.Time
	Rate                float64
	State               string // open, qualified, not_qualified, withdrawn
	Progress            *Decision
	Decision            *Decision
	DecidedAt           time.Time
	DecidedBy           string
}

// Seed is the bootstrap's seed for a qualification: fixed by its ID, so
// anyone re-running the decision on the same pairs gets the same bounds.
func Seed(id string) uint64 {
	h := fnv.New64a()
	h.Write([]byte("pqr/signer-qualification/" + id))
	return h.Sum64()
}

func service(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	return tenancy.Tx(ctx, db, tenancy.ServicePrincipal, f)
}

// OpenQualification opens a trainee's period with the first signer who
// re-grades their sample. The period is at least six weeks; rate is the
// share of the trainee's grades sampled meanwhile (TrainingRate if zero).
func OpenQualification(ctx context.Context, db *sql.DB, trainee, signer string, from, until time.Time, rate float64, by string) (string, error) {
	trainee, signer = strings.ToLower(strings.TrimSpace(trainee)), strings.ToLower(strings.TrimSpace(signer))
	if rate == 0 {
		rate = TrainingRate
	}
	if rate < Rate || rate > 1 {
		return "", fmt.Errorf("grading: a training rate from %.2f to 1", Rate)
	}
	if until.Before(from.AddDate(0, 0, 7*DefaultRule.MinWeeks)) {
		return "", fmt.Errorf("grading: a qualification runs at least %d weeks", DefaultRule.MinWeeks)
	}
	var id string
	err := service(ctx, db, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO pqr.signer_qualification (trainee, signer, opened_on, closes_on, rate, opened_by)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, trainee, signer, from.Format("2006-01-02"), until.Format("2006-01-02"), rate, by).Scan(&id)
	})
	return id, err
}

// Qualifications lists every qualification, newest first.
func Qualifications(ctx context.Context, db *sql.DB) ([]Qualification, error) {
	var qs []Qualification
	err := service(ctx, db, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT id::text, trainee, signer, opened_on, closes_on, rate::float8, state, progress, decision,
			coalesce(decided_at, 'epoch'), coalesce(decided_by, '') FROM pqr.signer_qualification ORDER BY opened_on DESC, trainee`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var q Qualification
			var prog, dec []byte
			if err := rs.Scan(&q.ID, &q.Trainee, &q.Signer, &q.Opened, &q.Closes, &q.Rate, &q.State, &prog, &dec, &q.DecidedAt, &q.DecidedBy); err != nil {
				return err
			}
			if prog != nil {
				q.Progress = new(Decision)
				if err := json.Unmarshal(prog, q.Progress); err != nil {
					return err
				}
			}
			if dec != nil {
				q.Decision = new(Decision)
				if err := json.Unmarshal(dec, q.Decision); err != nil {
					return err
				}
			}
			qs = append(qs, q)
		}
		return rs.Err()
	})
	return qs, err
}

// QualificationPairs reads a qualification's pairs.
func QualificationPairs(ctx context.Context, db *sql.DB, id string) ([]QualPair, error) {
	var ps []QualPair
	err := service(ctx, db, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT pair_id::text, week, trainee_rubric, trainee_grade, signer_rubric, signer_grade, band_moving
			FROM pqr.qualification_pairs($1)`, id)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var p QualPair
			var tr, sr float64
			if err := rs.Scan(&p.ID, &p.Week, &tr, &p.TraineeGr, &sr, &p.SignerGr, &p.BandMoving); err != nil {
				return err
			}
			p.Trainee, p.Signer = rubricIndex(tr), rubricIndex(sr)
			ps = append(ps, p)
		}
		return rs.Err()
	})
	return ps, err
}

// CheckQualification applies the rule to the pairs so far and records it as
// the qualification's progress.
func CheckQualification(ctx context.Context, db *sql.DB, id string) (Decision, error) {
	ps, err := QualificationPairs(ctx, db, id)
	if err != nil {
		return Decision{}, err
	}
	d := Decide(ps, DefaultRule, Seed(id))
	b, _ := json.Marshal(d)
	err = service(ctx, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE pqr.signer_qualification SET progress = $2, checked_at = now() WHERE id = $1 AND state = 'open'`, id, b)
		return err
	})
	return d, err
}

// ErrNotYet is a decision asked for before the rule passes and before the
// period closes: the qualification stays open.
var ErrNotYet = errors.New("grading: the rule has not passed and the period is still open: extend it, or decide again later")

// DecideQualification applies the rule and records the decision: qualified
// when it passes; otherwise, once the period has closed and close is set,
// not qualified. Before then a failing rule leaves it open (ErrNotYet).
func DecideQualification(ctx context.Context, db *sql.DB, id, by string, now time.Time, close bool) (Decision, string, error) {
	ps, err := QualificationPairs(ctx, db, id)
	if err != nil {
		return Decision{}, "", err
	}
	d := Decide(ps, DefaultRule, Seed(id))
	state := "qualified"
	if !d.Qualified {
		state = "not_qualified"
	}
	err = service(ctx, db, func(tx *sql.Tx) error {
		var cur string
		var closes time.Time
		if err := tx.QueryRowContext(ctx, `SELECT state, closes_on FROM pqr.signer_qualification WHERE id = $1 FOR UPDATE`, id).Scan(&cur, &closes); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("grading: no qualification %s", id)
			}
			return err
		}
		if cur != "open" {
			return fmt.Errorf("grading: qualification %s is %s already", id, cur)
		}
		if !d.Qualified && (!close || now.Before(closes.AddDate(0, 0, 1))) {
			return ErrNotYet
		}
		b, _ := json.Marshal(d)
		_, err := tx.ExecContext(ctx, `UPDATE pqr.signer_qualification SET state = $2, decision = $3, progress = $3, checked_at = now(),
			decided_at = now(), decided_by = $4 WHERE id = $1`, id, state, b, by)
		return err
	})
	if err != nil {
		return d, "open", err
	}
	return d, state, nil
}

// ExtendQualification moves an open period's closing date later (X-08:
// "Rule passes, or the period is extended").
func ExtendQualification(ctx context.Context, db *sql.DB, id string, until time.Time) error {
	return service(ctx, db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE pqr.signer_qualification SET closes_on = $2 WHERE id = $1 AND state = 'open' AND closes_on < $2`,
			id, until.Format("2006-01-02"))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("grading: qualification %s is not open, or already closes on or after %s", id, until.Format("2006-01-02"))
		}
		return nil
	})
}

// WithdrawSigner withdraws a qualified second signer's standing (the
// weekly report of their grades fell short, say): they sign nothing from
// the next request on, and qualify again only through a new period.
func WithdrawSigner(ctx context.Context, db *sql.DB, trainee, reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 300 {
		return errors.New("grading: give a one-line reason")
	}
	return service(ctx, db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE pqr.signer_qualification SET state = 'withdrawn', withdrawn_at = now(), withdrawn_reason = $2
			WHERE trainee = lower($1) AND state = 'qualified'`, trainee, reason)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("grading: %s is not a qualified signer", trainee)
		}
		return nil
	})
}

// Direction is the agreement of one pair of graders in a weekly review:
// who graded first, and who second, blind.
type Direction struct {
	First  string  `json:"first"`
	Second string  `json:"second"`
	Pairs  int     `json:"pairs"`
	Rubric float64 `json:"kappa_rubric"`
	Grade  float64 `json:"kappa_grade"`
}

// Directions splits the pairs by who graded first and who second: the
// analyst re-graded by the first signer, and, once a second signer
// qualifies, each signer's grades re-graded by the other.
func Directions(pairs []Pair) []Direction {
	type key struct{ a, b string }
	groups := map[key][]Pair{}
	for _, p := range pairs {
		k := key{strings.ToLower(p.FirstBy), strings.ToLower(strings.TrimPrefix(p.SecondBy, "signer:"))}
		groups[k] = append(groups[k], p)
	}
	var ds []Direction
	for k, ps := range groups {
		n := len(ps)
		ra, rb, ga, gb := make([]int, n), make([]int, n), make([]int, n), make([]int, n)
		for i, p := range ps {
			ra[i], rb[i], ga[i], gb[i] = rubricIndex(p.Rubric1), rubricIndex(p.Rubric2), p.Grade1, p.Grade2
		}
		d := Direction{First: k.a, Second: k.b, Pairs: n, Rubric: round3(kappaOf(ra, rb, 3)), Grade: round3(kappaOf(ga, gb, 5))}
		ds = append(ds, d)
	}
	sort.Slice(ds, func(i, j int) bool {
		if ds[i].First != ds[j].First {
			return ds[i].First < ds[j].First
		}
		return ds[i].Second < ds[j].Second
	})
	return ds
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

// progress re-checks every open qualification after the weekly review, and
// says when one is ready for a decision or past its closing date.
func (j *Jobs) progress(ctx context.Context) {
	qs, err := Qualifications(ctx, j.DB)
	if err != nil {
		if j.Log != nil {
			j.Log.Error("second signer: qualifications", "err", err)
		}
		return
	}
	for _, q := range qs {
		if q.State != "open" {
			continue
		}
		d, err := CheckQualification(ctx, j.DB, q.ID)
		if err != nil {
			if j.Log != nil {
				j.Log.Error("second signer: check", "qualification", q.ID, "err", err)
			}
			continue
		}
		if j.Metric != nil {
			j.Metric(ctx, "SignerQualificationPairs", float64(d.Pairs))
		}
		if j.Log != nil {
			j.Log.Info("second signer: progress", "trainee", q.Trainee, "pairs", d.Pairs, "weeks", d.Weeks,
				"lower_rubric", d.LRubric, "lower_grade", d.LGrade, "qualified", d.Qualified, "reasons", strings.Join(d.Reasons, "; "))
		}
		overdue := !j.now().Before(q.Closes.AddDate(0, 0, 1))
		if (!d.Qualified && !overdue) || j.Alert == nil {
			continue
		}
		subject := "Second signer: " + q.Trainee + " passes the qualification rule"
		next := "Record the decision with: admin signer decide " + q.ID
		if !d.Qualified {
			subject = "Second signer: " + q.Trainee + "'s period closed without passing"
			next = "Extend it (admin signer extend " + q.ID + " -until DATE) and revise the rubric notes, or record that it did not pass (admin signer decide -close " + q.ID + ")."
		}
		if err := j.Alert(ctx, subject, DescribeDecision(q, d)+"\n"+next+"\n"); err != nil && j.Log != nil {
			j.Log.Error("second signer: alert", "err", err)
		}
	}
}

// DescribeDecision is the rule's result in words, for the alert and the
// admin command.
func DescribeDecision(q Qualification, d Decision) string {
	verdict := "passes"
	if !d.Qualified {
		verdict = "does not pass: " + strings.Join(d.Reasons, "; ")
	}
	return fmt.Sprintf(`Qualification of %s, re-graded blind by %s, %s to %s (sample rate %.0f%%).

Pairs: %d over %d weeks (at least %d over %d)
Rubric levels: kappa %.3f, 95%% lower bound %.3f (at least %.2f)
Grades: kappa %.3f, 95%% lower bound %.3f (at least %.2f)
Worst week of %d or more pairs: %.3f (at least %.2f)
Items that moved a band: %d, %.0f%% graded identically (at least %.0f%%)
Grade disagreements: %d higher, %d lower; sign test p = %.3g (above %.2f)

The rule %s.
`, q.Trainee, q.Signer, q.Opened.Format("Mon 2 Jan 2006"), q.Closes.Format("Mon 2 Jan 2006"), q.Rate*100,
		d.Pairs, d.Weeks, DefaultRule.MinPairs, DefaultRule.MinWeeks,
		d.KRubric, d.LRubric, DefaultRule.KappaLower, d.KGrade, d.LGrade, DefaultRule.KappaLower,
		WeekPairs, d.WorstWeek, DefaultRule.WeekFloor, d.BandItems, d.BandExact*100, DefaultRule.BandExact*100,
		d.Up, d.Down, d.BiasP, DefaultRule.BiasP, verdict)
}
