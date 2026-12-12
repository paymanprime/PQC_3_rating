package grading

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store/storetest"
)

// TestQualification (Q-1, X-08): the trainee's July-to-September pairs with
// the first signer, read from the database, pass the rule; pairs with
// anyone else, or from before the period, do not count; before the rule
// passes the trainee signs nothing, whatever the application lets through;
// once qualified they sign others' grades but not their own; the weekly
// review reports both directions; and a withdrawal takes signing away.
func TestQualification(t *testing.T) {
	su := storetest.New(t)
	app, grader := storetest.Roles(t, su)
	ctx := context.Background()
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	const (
		sup     = "00000000-0000-4000-8000-0000000000c1"
		trainee = "analyst@rating.example"
		first   = "c@rating.example"
	)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll', 'payroll.example')`, sup)
	opened := time.Date(2028, 7, 3, 0, 0, 0, 0, time.UTC)
	closes := time.Date(2028, 9, 29, 0, 0, 0, 0, time.UTC)

	if _, err := OpenQualification(ctx, app, trainee, first, opened, opened.AddDate(0, 0, 20), 0, "c"); err == nil {
		t.Error("a three-week period opened")
	}
	id, err := OpenQualification(ctx, app, "Analyst@Rating.example", first, opened, closes, 0, "c")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenQualification(ctx, app, trainee, first, opened, closes, 0, "c"); err == nil {
		t.Error("two open periods for one trainee")
	}

	n := 0
	item := func(by string, at time.Time, rubric float64, grade int, approvedBy string) string {
		n++
		q := fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
		a := fmt.Sprintf("10000000-0000-4000-8000-%012d", n)
		x(`INSERT INTO pqr.answer (id, supplier_id, question_id, status) VALUES ($1, $2, $3, 'submitted')`, a, sup, fmt.Sprintf("Q%d", n))
		x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, question_id, state, rubric, grade, graded_by, graded_at, approved_by, band_change_confirmed)
			VALUES ($1, $2, $3, $4, 'graded', $5, $6, $7, $8, NULLIF($9, ''), $9 <> '')`, q, sup, a, fmt.Sprintf("Q%d", n), rubric, grade, by, at, approvedBy)
		return q
	}
	pair := func(q, firstBy, secondBy string, rubric float64, grade int, at time.Time) {
		x(`INSERT INTO pqr.v3_pair (id, run, queue_id, stratum, position) VALUES ($1, 'double', $1, $2, $3)`, q, firstBy, n)
		x(`INSERT INTO pqr.v3_grade (pair_id, grader, rubric, grade, graded_at) VALUES ($1, $2, $3, $4, $5)`, q, "signer:"+secondBy, rubric, grade, at)
	}
	// 200 pairs over eight weeks from a steady trainee (hand grades stop at E2).
	clamp := func(g int) int { return min(g, 2) }
	sim := Simulate(200, 8, 0.05, 0, 1)
	for i, p := range sim {
		at := opened.Add(time.Duration(p.Week)*7*24*time.Hour + time.Duration(i%30)*time.Hour)
		approved := ""
		if p.BandMoving {
			approved = first
		}
		q := item(trainee, at, float64(p.Trainee)/2, clamp(p.TraineeGr), approved)
		pair(q, trainee, first, float64(p.Signer)/2, clamp(p.SignerGr), at.Add(48*time.Hour))
	}
	// Not counted: a pair re-graded by someone else, one from before the
	// period, and the first signer's own grade re-graded by the trainee.
	q := item(trainee, opened.AddDate(0, 0, 3), 1, 2, "")
	pair(q, trainee, "b@rating.example", 0, 0, opened.AddDate(0, 0, 4))
	q = item(trainee, opened.AddDate(0, 0, -3), 1, 2, "")
	pair(q, trainee, first, 0, 0, opened.AddDate(0, 0, 1))
	q = item(first, opened.AddDate(0, 0, 3), 1, 2, "")
	pair(q, first, trainee, 0, 0, opened.AddDate(0, 0, 4))

	ps, err := QualificationPairs(ctx, app, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 200 {
		t.Fatalf("%d pairs, want 200", len(ps))
	}
	band := 0
	for _, p := range ps {
		if p.BandMoving {
			band++
		}
	}
	if band == 0 || ps[0].Week != 0 || ps[len(ps)-1].Week != 7 {
		t.Errorf("band items %d, weeks %d to %d", band, ps[0].Week, ps[len(ps)-1].Week)
	}

	// Graders' sessions, as the staff site opens them.
	as := func(who string, f func(*sql.Tx) error) error {
		tx, err := grader.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback() //nolint:errcheck
		if _, err := tx.Exec(`SELECT set_config('app.actor', $1, true)`, "signer:"+who); err != nil {
			t.Fatal(err)
		}
		if err := f(tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	held := func(by string) string {
		n++
		q := fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
		a := fmt.Sprintf("10000000-0000-4000-8000-%012d", n)
		x(`INSERT INTO pqr.answer (id, supplier_id, question_id, status) VALUES ($1, $2, $3, 'submitted')`, a, sup, fmt.Sprintf("Q%d", n))
		x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, question_id, state, held_rubric, held_grade, held_reason, held_by, held_at)
			VALUES ($1, $2, $3, $4, 'queued', 1, 2, 'TLS 1.3 with ML-KEM on page 3', $5, now())`, q, sup, a, fmt.Sprintf("Q%d", n), by)
		return q
	}
	approve := func(who, q string) error {
		return as(who, func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE pqr.grade_queue SET rubric = held_rubric, grade = held_grade, reason = held_reason, graded_by = held_by,
				graded_at = now(), state = 'graded', band_change_confirmed = true, approved_by = $2, held_rubric = NULL, held_grade = NULL,
				held_reason = NULL, held_by = NULL, held_at = NULL WHERE id = $1`, q, who)
			return err
		})
	}
	gradeConfirmed := func(who, q string) error {
		return as(who, func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE pqr.grade_queue SET rubric = 1, grade = 2, reason = 'r', graded_by = $2, graded_at = now(), state = 'graded',
				band_change_confirmed = true WHERE id = $1`, q, who)
			return err
		})
	}
	fresh := func() string {
		n++
		q := fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
		a := fmt.Sprintf("10000000-0000-4000-8000-%012d", n)
		x(`INSERT INTO pqr.answer (id, supplier_id, question_id, status) VALUES ($1, $2, $3, 'submitted')`, a, sup, fmt.Sprintf("Q%d", n))
		x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, question_id, state) VALUES ($1, $2, $3, $4, 'queued')`, q, sup, a, fmt.Sprintf("Q%d", n))
		return q
	}
	refused := func(err error, want string) bool {
		return err != nil && strings.Contains(err.Error(), want)
	}

	// In training: the trainee signs nothing.
	other := held("b-analyst@rating.example")
	if err := approve(trainee, other); !refused(err, "only a qualified signer signs grades") {
		t.Errorf("trainee approved a held grade: %v", err)
	}
	if err := gradeConfirmed(trainee, fresh()); !refused(err, "only a qualified signer") {
		t.Errorf("trainee confirmed a band change: %v", err)
	}
	// Grading without a band change, and holding, are theirs to do.
	if err := as(trainee, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE pqr.grade_queue SET rubric = 0.5, grade = 1, reason = 'r', graded_by = $2, graded_at = now(), state = 'graded'
			WHERE id = $1`, fresh(), trainee)
		return err
	}); err != nil {
		t.Errorf("trainee's ordinary grade: %v", err)
	}

	// Before the period closes, a failing rule leaves it open.
	short, err := OpenQualification(ctx, app, "d-analyst@rating.example", first, opened, closes, 0.5, "c")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecideQualification(ctx, app, short, "c", opened.AddDate(0, 1, 0), true); !errors.Is(err, ErrNotYet) {
		t.Errorf("an empty qualification decided early: %v", err)
	}
	if err := ExtendQualification(ctx, app, short, closes.AddDate(0, 0, -1)); err == nil {
		t.Error("a qualification shortened")
	}
	if err := ExtendQualification(ctx, app, short, closes.AddDate(0, 0, 28)); err != nil {
		t.Error(err)
	}
	d, state, err := DecideQualification(ctx, app, short, "c", closes.AddDate(0, 0, 29), true)
	if err != nil || state != "not_qualified" || d.Qualified {
		t.Errorf("closed without passing: %v %v %+v", state, err, d)
	}

	// The weekly progress check, then the decision.
	var mailed []string
	j := &Jobs{DB: app, Now: func() time.Time { return opened.AddDate(0, 0, 60) },
		Alert: func(_ context.Context, subject, body string) error {
			mailed = append(mailed, subject+"\n"+body)
			return nil
		}}
	j.progress(ctx)
	if len(mailed) != 1 || !strings.Contains(mailed[0], "passes the qualification rule") || !strings.Contains(mailed[0], "Pairs: 200 over 8 weeks") {
		t.Errorf("progress alert: %q", mailed)
	}
	d, state, err = DecideQualification(ctx, app, id, "c", opened.AddDate(0, 0, 60), false)
	if err != nil || state != "qualified" {
		t.Fatalf("decision: %v %v %+v", state, err, d)
	}
	t.Logf("%s", DescribeDecision(Qualification{Trainee: trainee, Signer: first, Opened: opened, Closes: closes, Rate: TrainingRate}, d))
	if d.LRubric < 0.80 || d.LGrade < 0.80 || d.Pairs != 200 {
		t.Errorf("decision %+v", d)
	}
	if again := Decide(ps, DefaultRule, Seed(id)); again.LRubric != d.LRubric || again.LGrade != d.LGrade {
		t.Errorf("the decision does not reproduce from the pairs: %v %v", again.LRubric, d.LRubric)
	}
	if _, _, err := DecideQualification(ctx, app, id, "c", opened.AddDate(0, 0, 61), false); err == nil {
		t.Error("decided twice")
	}
	var st string
	if err := grader.QueryRow(`SELECT state FROM pqr.signer_standing($1)`, trainee).Scan(&st); err != nil || st != "qualified" {
		t.Errorf("standing %q %v", st, err)
	}
	var second bool
	if err := grader.QueryRow(`SELECT pqr.signer_second_qualified()`).Scan(&second); err != nil || !second {
		t.Errorf("second qualified %v %v", second, err)
	}
	// A decision stands.
	for _, q := range []string{
		`UPDATE pqr.signer_qualification SET decision = '{"qualified": true}' WHERE id = '` + id + `'`,
		`UPDATE pqr.signer_qualification SET state = 'not_qualified' WHERE id = '` + id + `'`,
		`UPDATE pqr.signer_qualification SET trainee = 'e@rating.example' WHERE id = '` + id + `'`,
	} {
		if _, err := su.Exec(q); err == nil {
			t.Errorf("changed a decision: %s", q)
		}
	}

	// Qualified: signs others' grades, not their own.
	if err := approve(trainee, other); err != nil {
		t.Errorf("second signer approving another's held grade: %v", err)
	}
	own := held(trainee)
	if err := approve(trainee, own); !refused(err, "does not sign their own grades") {
		t.Errorf("second signer approved their own held grade: %v", err)
	}
	if err := gradeConfirmed(trainee, fresh()); !refused(err, "does not sign their own grades") {
		t.Errorf("second signer confirmed their own band change: %v", err)
	}
	// The first signer approves the second signer's held grade.
	if err := approve(first, own); err != nil {
		t.Errorf("first signer approving the second's grade: %v", err)
	}

	// The weekly review splits the pairs by direction.
	monday := Monday(opened.AddDate(0, 0, 70))
	w, err := (&Jobs{DB: app, Now: func() time.Time { return monday }}).Review(ctx, monday)
	if err != nil {
		t.Fatal(err)
	}
	dirs := map[string]int{}
	for _, d := range w.Directions {
		dirs[d.First+">"+d.Second] = d.Pairs
	}
	if dirs[trainee+">"+first] != 201 || dirs[trainee+">b@rating.example"] != 1 || dirs[first+">"+trainee] != 1 {
		t.Errorf("directions %+v", w.Directions)
	}
	var stored string
	if err := su.QueryRow(`SELECT directions::text FROM pqr.grading_week WHERE week = $1`, monday).Scan(&stored); err != nil ||
		!strings.Contains(stored, `"first": "c@rating.example", "pairs": 1, "second": "analyst@rating.example"`) {
		t.Errorf("stored directions %s %v", stored, err)
	}

	// Withdrawn: signs nothing again.
	if err := WithdrawSigner(ctx, app, trainee, "weekly agreement below 0.80 for three weeks"); err != nil {
		t.Fatal(err)
	}
	if err := approve(trainee, held("b-analyst@rating.example")); !refused(err, "only a qualified signer") {
		t.Errorf("a withdrawn signer approved: %v", err)
	}
	if err := WithdrawSigner(ctx, app, trainee, "again"); err == nil {
		t.Error("withdrew twice")
	}
	qs, err := Qualifications(ctx, app)
	if err != nil || len(qs) != 2 {
		t.Fatalf("%d qualifications %v", len(qs), err)
	}
	states := map[string]string{}
	for _, q := range qs {
		states[q.Trainee] = q.State
	}
	if states[trainee] != "withdrawn" || states["d-analyst@rating.example"] != "not_qualified" {
		t.Errorf("states %v", states)
	}
	// Tenants and the graders read no pairs and write no qualification.
	if _, err := grader.Exec(`UPDATE pqr.signer_qualification SET closes_on = closes_on + 7`); err == nil {
		t.Error("a grader extended a qualification")
	}
	var cnt int
	if err := app.QueryRow(`SELECT count(*) FROM pqr.qualification_pairs($1)`, id).Scan(&cnt); err != nil || cnt != 0 {
		t.Errorf("pairs outside the service: %d %v", cnt, err)
	}
}
