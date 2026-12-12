package app

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/paymanprime/rating_pqc/grading"
)

// The second signer (Stage 7 plan, "The second signer"; Q-1). An evidence
// analyst in training grades as usual, with a larger share of their grades
// sampled for the first signer to re-grade blind; once the qualification
// rule has passed and the decision is recorded (admin signer decide), they
// sign others' grades as well, but never their own: their own grade that
// moves a band still waits for another signer, and the database refuses a
// signing act by anyone trained and not qualified (pqr.grade_queue_signer).

// standing is a staff member's place in that scheme: "" (never a trainee),
// "open" (in training), "qualified" (a second signer) or "trainee"
// (trained, not qualified, or withdrawn).
type standing struct {
	State string
	Rate  float64 // the share of their grades sampled while in training
}

// loadStanding reads an analyst's standing for this request: a decision or
// a withdrawal takes effect on the next page.
func (s *Server) loadStanding(c *Call) error {
	if c.staff == nil || !s.Analysts[c.staff.Email] {
		return nil
	}
	err := s.Grader.QueryRowContext(c.R.Context(), `SELECT state, rate::float8 FROM pqr.signer_standing($1)`, c.staff.Email).
		Scan(&c.standing.State, &c.standing.Rate)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}

// analyst reports an analyst who signs nothing: not, or not yet, a second
// signer.
func (c *Call) analyst() bool {
	return c.staff != nil && c.S.Analysts[c.staff.Email] && c.standing.State != "qualified"
}

// second reports a qualified second signer.
func (c *Call) second() bool {
	return c.staff != nil && c.S.Analysts[c.staff.Email] && c.standing.State == "qualified"
}

// gradeActor is how a grade is audited: an analyst's as the analyst's, a
// signer's (the second signer's included) as a signer's.
func (c *Call) gradeActor() string {
	if c.analyst() {
		return "analyst:" + c.staff.Email
	}
	return "signer:" + c.staff.Email
}

// sampleRate is the share of a grader's hand grades put in the blind
// double-graded sample: a trainee's at their qualification's rate, an
// analyst's or a second signer's at 10%, and a first signer's at 10% once a
// second signer can re-grade them (the weekly report then covers both
// directions); otherwise none.
func (s *Server) sampleRate(ctx context.Context, tx *sql.Tx, grader string) (float64, error) {
	grader = strings.ToLower(grader)
	if s.Analysts[grader] {
		var state string
		var rate float64
		err := tx.QueryRowContext(ctx, `SELECT state, rate::float8 FROM pqr.signer_standing($1)`, grader).Scan(&state, &rate)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return grading.Rate, nil
		case err != nil:
			return 0, err
		case state == "open":
			return rate, nil
		}
		return grading.Rate, nil
	}
	if s.V3Graders[grader] {
		return 0, nil
	}
	var second bool
	if err := tx.QueryRowContext(ctx, `SELECT pqr.signer_second_qualified()`).Scan(&second); err != nil {
		return 0, err
	}
	if second {
		return grading.Rate, nil
	}
	return 0, nil
}
