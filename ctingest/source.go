package ctingest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/discovery"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Sources of new hostnames for a monitored supplier's discovery, the global
// flag ct_source (C-1): the certificate-search API alone until the decision;
// "both" adds what ingestion found to the API's answer (the API kept for
// history, perhaps on a smaller plan); "ingest" answers from ingestion
// alone, so names issued before ingestion began are not found.
const (
	SourceAPI    = "api"
	SourceBoth   = "both"
	SourceIngest = "ingest"
)

// Source is certificate search for the discovery of monitored suppliers,
// as ct_source says. The free check keeps the API: ingestion follows only
// monitored domains.
type Source struct {
	DB  *sql.DB
	API discovery.CT
}

// Mode reads ct_source; anything unset or unknown is the API.
func (s *Source) Mode(ctx context.Context) (string, error) {
	var v string
	err := freecheck.Flag(ctx, s.DB, "ct_source", &v)
	if errors.Is(err, sql.ErrNoRows) {
		return SourceAPI, nil
	}
	if err != nil {
		return "", err
	}
	switch v {
	case SourceBoth, SourceIngest:
		return v, nil
	}
	return SourceAPI, nil
}

// Found is what ingestion found under a domain, as issuances.
func Found(ctx context.Context, db *sql.DB, domain string) ([]ctsearch.Issuance, error) {
	var out []ctsearch.Issuance
	err := tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT f.host, f.entry_time, l.name, f.entry_index FROM pqr.ct_found f JOIN pqr.ct_log l ON l.id = f.log_id
			WHERE f.host = $1 OR f.host LIKE '%.' || $1 ORDER BY f.host`, strings.ToLower(domain))
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var host, log string
			var at time.Time
			var idx int64
			if err := rs.Scan(&host, &at, &log, &idx); err != nil {
				return err
			}
			out = append(out, ctsearch.Issuance{ID: fmt.Sprintf("ct:%s:%d", log, idx), DNSNames: []string{host}, NotBefore: at, NotAfter: at.Add(90 * 24 * time.Hour)})
		}
		return rs.Err()
	})
	return out, err
}

// Domain implements discovery.CT.
func (s *Source) Domain(ctx context.Context, domain string) (ctsearch.Result, error) {
	mode, err := s.Mode(ctx)
	if err != nil {
		return ctsearch.Result{}, err
	}
	var r ctsearch.Result
	if mode != SourceIngest {
		if r, err = s.API.Domain(ctx, domain); err != nil {
			return r, err
		}
	} else {
		r.Query = domain
	}
	if mode == SourceAPI {
		return r, nil
	}
	found, err := Found(ctx, s.DB, domain)
	if err != nil {
		return r, err
	}
	r.Issuances = append(r.Issuances, found...)
	return r, nil
}

// Host implements discovery.CT: single hosts stay the API's.
func (s *Source) Host(ctx context.Context, host string) (ctsearch.Result, error) {
	return s.API.Host(ctx, host)
}
