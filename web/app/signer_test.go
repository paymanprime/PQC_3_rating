package app

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/grading"
)

// TestSecondSigner (Stage 7, Q-1): an analyst in training grades as before,
// with a larger share sampled for the first signer; once qualified they
// reach the signer's pages and sign another analyst's held grade, but their
// own grade that moves a band waits for another signer; and the first
// signer's grades are then sampled too, for the second to re-grade.
func TestSecondSigner(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.s.Staff.Allowed[analystEmail] = true
	w.s.Analysts = map[string]bool{analystEmail: true}
	analyst := w.as(principal{name: "analyst", group: gSt, email: analystEmail})
	signer := w.as(w.person("signer"))
	qSA, qX := w.ids["qSA"], w.ids["qX"]

	opened := time.Date(2028, 7, 3, 0, 0, 0, 0, time.UTC)
	if _, err := grading.OpenQualification(ctx, w.app, analystEmail, signerEmail, opened, opened.AddDate(0, 0, 88), 0, "c"); err != nil {
		t.Fatal(err)
	}
	// A key that picks qX at the training rate but not at 10%: the trainee's
	// larger share shows.
	for i := 0; ; i++ {
		k := []byte(fmt.Sprintf("sample-key-%d", i))
		if grading.Selected(k, qX, grading.TrainingRate) && !grading.Selected(k, qX, grading.Rate) {
			w.s.SampleKey = k
			break
		}
	}
	rate := func(who string) float64 {
		t.Helper()
		tx, err := w.grader.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback() //nolint:errcheck
		r, err := w.s.sampleRate(ctx, tx, who)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := rate(analystEmail); r != grading.TrainingRate {
		t.Errorf("trainee's rate %v", r)
	}
	if r := rate(signerEmail); r != 0 {
		t.Errorf("first signer's rate before a second qualifies: %v", r)
	}

	// In training: the queue says so; signing stays the signer's.
	must(t, analyst.get("/staff/"), http.StatusOK, "training as second signer")
	must(t, analyst.post("/staff/items/"+qSA, url.Values{"action": {"approve"}}), http.StatusForbidden)
	if r := analyst.get("/staff/contradictions"); r.code != http.StatusSeeOther {
		t.Errorf("a trainee reached the contradictions: %d", r.code)
	}
	must(t, analyst.post("/staff/items/"+qX, url.Values{"rubric": {"1"}, "grade": {"1"}, "passage": {"answer"}, "reason": {"specific statement"}}),
		http.StatusSeeOther, "Graded")
	var n int
	_ = w.su.QueryRow(`SELECT count(*) FROM pqr.v3_pair WHERE run = 'double' AND queue_id = $1`, qX).Scan(&n)
	if n != 1 {
		t.Error("the trainee's grade was not sampled at the training rate")
	}

	// The decision is recorded: a second signer from the next page on.
	if _, err := w.su.Exec(`UPDATE pqr.signer_qualification SET state = 'qualified', decision = '{"qualified": true}', decided_at = now(),
		decided_by = 'c' WHERE trainee = $1`, analystEmail); err != nil {
		t.Fatal(err)
	}
	if r := rate(analystEmail); r != grading.Rate {
		t.Errorf("second signer's rate %v", r)
	}
	if r := rate(signerEmail); r != grading.Rate {
		t.Errorf("first signer's rate once a second qualifies: %v", r)
	}
	must(t, analyst.get("/staff/"), http.StatusOK, "You are a second signer")
	must(t, analyst.get("/staff/contradictions"), http.StatusOK)
	must(t, analyst.get("/staff/v3"), http.StatusOK)

	// Their own grade that moves a band is held, whatever they send.
	w.s.Impact = func(ctx context.Context, id string, rubric float64, grade int) ([]BandChange, error) {
		return []BandChange{{From: "E", To: "D"}}, nil
	}
	must(t, analyst.post("/staff/items/"+qSA, url.Values{"rubric": {"1"}, "grade": {"2"}, "passage": {"p2 l4"}, "reason": {"dated plan"}, "confirm": {"1"}}),
		http.StatusSeeOther, "Held+for+a+signer")
	must(t, analyst.get("/staff/items/"+qSA), http.StatusOK, "Your grade, held", "a second signer does not sign their own grades")
	must(t, analyst.post("/staff/items/"+qSA, url.Values{"action": {"approve"}}), http.StatusBadRequest, "Another signer decides your own held grade")
	var state string
	_ = w.su.QueryRow(`SELECT state FROM pqr.grade_queue WHERE id = $1`, qSA).Scan(&state)
	if state != "queued" {
		t.Fatalf("own grade approved: %s", state)
	}
	must(t, signer.post("/staff/items/"+qSA, url.Values{"action": {"approve"}}), http.StatusSeeOther, "Approved")
	var audit int
	_ = w.su.QueryRow(`SELECT count(*) FROM audit.log WHERE actor = $1 AND action = 'grade.hold'`, "signer:"+analystEmail).Scan(&audit)
	if audit != 1 {
		t.Errorf("the second signer's hold audited %d times as a signer's", audit)
	}

	// Another analyst's held grade: the second signer approves it.
	const other = "b-analyst@rating.example"
	w.s.Analysts[other] = true
	var item string
	if err := w.su.QueryRow(`INSERT INTO pqr.grade_queue (supplier_id, answer_id, question_id, held_rubric, held_grade, held_reason, held_by, held_at)
		SELECT supplier_id, answer_id, 'L2', 0.5, 1, 'migration plan undated', $2, now() FROM pqr.grade_queue WHERE id = $1 RETURNING id::text`,
		qX, other).Scan(&item); err != nil {
		t.Fatal(err)
	}
	must(t, analyst.get("/staff/items/"+item), http.StatusOK, "An analyst's grade, held", "Approve the grade")
	must(t, analyst.post("/staff/items/"+item, url.Values{"action": {"approve"}}), http.StatusSeeOther, "Approved")
	var approvedBy string
	_ = w.su.QueryRow(`SELECT state, approved_by FROM pqr.grade_queue WHERE id = $1`, item).Scan(&state, &approvedBy)
	if state != "graded" || approvedBy != analystEmail {
		t.Errorf("second signer's approval: %s %s", state, approvedBy)
	}

	// Withdrawn: an analyst again from the next page on.
	if err := grading.WithdrawSigner(ctx, w.app, analystEmail, "agreement fell below 0.80"); err != nil {
		t.Fatal(err)
	}
	if r := analyst.get("/staff/contradictions"); r.code != http.StatusSeeOther {
		t.Errorf("a withdrawn signer reached the contradictions: %d", r.code)
	}
	mustNot(t, analyst.get("/staff/"), "You are a second signer", "training as second signer")
}
