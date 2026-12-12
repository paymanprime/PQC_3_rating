package main

import (
	"context"
	"errors"
	"log/slog"

	"github.com/paymanprime/rating_pqc/fourthparty"
	"github.com/paymanprime/rating_pqc/fourthparty/graph"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/refdata"
)

// stage7 registers Stage 7's jobs and returns their schedulers: the hourly
// classification of the fourth-party graph.
func stage7(app *appenv.App, q *jobq.Queue, log *slog.Logger) []func(context.Context) error {
	d := app.Deps
	fc := &graph.Classifier{DB: d.DB, Metric: d.Metrics, Log: log}
	if ref, ok := d.Ref.(*appenv.Ref); ok && ref != nil {
		fc.Ranges = func(ctx context.Context) (*fourthparty.Ranges, string, error) {
			return refdata.LoadProviderRanges(ctx, ref.Store)
		}
	} else {
		fc.Ranges = func(context.Context) (*fourthparty.Ranges, string, error) {
			return nil, "", errors.New("no reference data bucket")
		}
	}
	fc.Register(q)
	return []func(context.Context) error{fc.Schedule}
}
