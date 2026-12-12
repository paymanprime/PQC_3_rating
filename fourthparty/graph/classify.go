// Package graph keeps the fourth-party graph in the database (Stage 7 plan,
// "The fourth-party graph"): the hourly classification of the probes' DNS,
// certificate and identity-provider facts into edges, and a buyer's views of
// its own portfolio built from them. Package fourthparty holds the rules and
// the arithmetic; this package reads and writes.
package graph

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/fourthparty"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/ratings"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// KindClassify is the hourly classification.
const KindClassify = "fourthparty_classify"

// Batch is how many subjects of each kind one run classifies at most; the
// hourly runs catch up after a rules change at 71,400 endpoints within a day.
const Batch = 20000

// Classifier classifies observations into edges.
type Classifier struct {
	DB *sql.DB
	// Ranges gives the provider address lists in force and the SHA-256 that
	// names them; nil, or an error, classifies by name rules only.
	Ranges func(ctx context.Context) (*fourthparty.Ranges, string, error)
	Rules  []fourthparty.Rule // nil: fourthparty.DefaultRules
	Batch  int
	Now    func() time.Time
	Metric func(ctx context.Context, name string, v float64)
	Log    *slog.Logger
}

func (c *Classifier) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Classifier) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

// Register adds the job kind.
func (c *Classifier) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindClassify] = jobq.Kind{Timeout: 30 * time.Minute, Handler: func(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
		_, err := c.Run(ctx)
		return err
	}}
}

// Schedule queues this hour's run.
func (c *Classifier) Schedule(ctx context.Context) error {
	now := c.now().UTC()
	_, err := jobq.Insert(ctx, c.DB, KindClassify, now.Format("2006-01-02T15"), struct{}{}, now.Truncate(time.Hour).Add(20*time.Minute))
	return err
}

// Stats is one run's outcome.
type Stats struct {
	Version  string `json:"version"`
	Hosts    int    `json:"hosts"`
	Zones    int    `json:"zones"`
	IdPs     int    `json:"idps"`
	Edges    int    `json:"edges"`
	Changed  int    `json:"cdn_changed"` // hosts whose CDN edges changed
	Rescored int    `json:"rescored"`    // suppliers queued for re-scoring
}

type subject struct {
	name, kind string
	at         sql.NullTime
	obs        fourthparty.Observation
}

// Run classifies every subject whose signals are newer than its edges, or
// that was classified under other rules or lists, and queues a re-score of
// each supplier with an endpoint whose CDN changed: method 1.3 marks those
// endpoints as edges.
func (c *Classifier) Run(ctx context.Context) (Stats, error) {
	rules := c.Rules
	if rules == nil {
		var err error
		if rules, err = fourthparty.DefaultRules(); err != nil {
			return Stats{}, err
		}
	}
	var rg *fourthparty.Ranges
	sha := "none"
	if c.Ranges != nil {
		r, s, err := c.Ranges(ctx)
		if err != nil {
			c.log().Warn("fourth parties: no provider address lists; classifying by name only", "err", err)
		} else {
			rg, sha = r, s
		}
	}
	st := Stats{Version: fourthparty.RulesHash(rules) + "/" + sha}
	batch := c.Batch
	if batch == 0 {
		batch = Batch
	}
	var subjects []subject
	err := tenancy.Tx(ctx, c.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var err error
		subjects, err = due(ctx, tx, st.Version, batch)
		return err
	})
	if err != nil {
		return st, err
	}
	changedHosts := map[string]bool{}
	for start := 0; start < len(subjects); start += 500 {
		end := min(start+500, len(subjects))
		err := tenancy.Tx(ctx, c.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			for _, s := range subjects[start:end] {
				edges := fourthparty.Classify(s.obs, rules, rg)
				n, cdnChanged, err := write(ctx, tx, s, edges, st.Version, c.now())
				if err != nil {
					return fmt.Errorf("fourth parties: %s %s: %w", s.kind, s.name, err)
				}
				st.Edges += n
				switch s.kind {
				case "host":
					st.Hosts++
					if cdnChanged {
						changedHosts[s.name] = true
					}
				case "zone":
					st.Zones++
				default:
					st.IdPs++
				}
			}
			return nil
		})
		if err != nil {
			return st, err
		}
	}
	st.Changed = len(changedHosts)
	if len(changedHosts) > 0 {
		hosts := make([]string, 0, len(changedHosts))
		for h := range changedHosts {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		err := tenancy.Tx(ctx, c.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			rs, err := tx.QueryContext(ctx, `SELECT DISTINCT supplier_id::text FROM pqr.endpoint WHERE host = ANY($1) AND removed_at IS NULL`, pq.Array(hosts))
			if err != nil {
				return err
			}
			var sups []string
			for rs.Next() {
				var s string
				if err := rs.Scan(&s); err != nil {
					rs.Close()
					return err
				}
				sups = append(sups, s)
			}
			rs.Close()
			key := c.now().UTC().Format("2006-01-02T15")
			for _, s := range sups {
				if _, err := jobq.Insert(ctx, tx, ratings.KindRescoreSupplier, s+"/fp/"+key, ratings.SupplierArgs{Supplier: s}, c.now()); err != nil {
					return err
				}
			}
			st.Rescored = len(sups)
			return nil
		})
		if err != nil {
			return st, err
		}
	}
	if c.Metric != nil {
		c.Metric(ctx, "FourthPartySubjectsClassified", float64(st.Hosts+st.Zones+st.IdPs))
		c.Metric(ctx, "FourthPartyCDNChanges", float64(st.Changed))
	}
	c.log().Info("fourth parties classified", "version", st.Version, "hosts", st.Hosts, "zones", st.Zones, "idps", st.IdPs,
		"edges", st.Edges, "cdn_changed", st.Changed, "rescored", st.Rescored)
	return st, nil
}

type fpFacts struct {
	Facts struct {
		FP fourthparty.DNSResult `json:"fp"`
	} `json:"facts"`
}

// due lists the subjects to classify: hosts and zones with an FP
// observation newer than their classification (for a host, or a newer TLS
// state, whose issuer is a signal), identity-provider hosts not yet
// classified; and everything classified under another version.
func due(ctx context.Context, tx *sql.Tx, version string, limit int) ([]subject, error) {
	var out []subject
	for _, zone := range []bool{false, true} {
		kind := "host"
		if zone {
			kind = "zone"
		}
		rs, err := tx.QueryContext(ctx, `SELECT t.host, o.at, o.detail, iss.org, greatest(o.at, iss.at)
			FROM pqr.target t
			JOIN LATERAL (SELECT o.at, o.detail FROM pqr.observation o WHERE o.target_id = t.id AND o.probe = 'FP' AND o.outcome = 'ok'
			    AND coalesce((o.detail->'facts'->'fp'->>'zone')::boolean, false) = $1
			  ORDER BY o.at DESC LIMIT 1) o ON true
			LEFT JOIN LATERAL (SELECT st.majority->'facts'->>'issuer_org' AS org, st.observed_at AS at FROM pqr.target t2
			    JOIN pqr.observation_state st ON st.target_id = t2.id
			  WHERE NOT $1 AND t2.host = t.host AND t2.protocol = 'tls' AND st.majority IS NOT NULL
			  ORDER BY t2.port = 443 DESC, st.observed_at DESC LIMIT 1) iss ON true
			LEFT JOIN pqr.fp_subject s ON s.subject = t.host AND s.kind = $2
			WHERE t.protocol = 'fp' AND (s.subject IS NULL OR s.version <> $3 OR s.signals_at IS NULL OR s.signals_at < greatest(o.at, iss.at))
			ORDER BY s.classified_at NULLS FIRST, t.host LIMIT $4`, zone, kind, version, limit)
		if err != nil {
			return nil, err
		}
		for rs.Next() {
			var s subject
			var at time.Time
			var detail []byte
			var org sql.NullString
			if err := rs.Scan(&s.name, &at, &detail, &org, &s.at); err != nil {
				rs.Close()
				return nil, err
			}
			var f fpFacts
			if err := json.Unmarshal(detail, &f); err != nil {
				rs.Close()
				return nil, err
			}
			f.Facts.FP.Host, f.Facts.FP.Zone = s.name, zone
			s.kind, s.obs = kind, f.Facts.FP.Observation("")
			if !zone {
				// A zone contributes name servers and mail only; a host,
				// CDN, cloud and its certificate's issuer.
				s.obs.NS, s.obs.MX = nil, nil
				s.obs.IssuerOrg = org.String
			} else {
				s.obs.Chain, s.obs.CNAME, s.obs.IPs = nil, "", nil
			}
			out = append(out, s)
		}
		rs.Close()
		if err := rs.Err(); err != nil {
			return nil, err
		}
	}
	rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (h) h, url FROM (
		  SELECT substring(i.url FROM '^https://([^/:]+)') AS h, i.url FROM pqr.idp i WHERE i.kind = 'oidc' AND i.removed_at IS NULL) x
		LEFT JOIN pqr.fp_subject s ON s.subject = x.h AND s.kind = 'idp'
		WHERE x.h IS NOT NULL AND (s.subject IS NULL OR s.version <> $1) ORDER BY h, url LIMIT $2`, version, limit)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	for rs.Next() {
		var s subject
		var url string
		if err := rs.Scan(&s.name, &url); err != nil {
			return nil, err
		}
		s.kind, s.obs = "idp", fourthparty.Observation{Host: s.name, OIDCIssuer: url}
		out = append(out, s)
	}
	return out, rs.Err()
}

func cdnSet(edges []fourthparty.Edge) string {
	var ps []string
	for _, e := range edges {
		if e.Category == fourthparty.CDN && e.Confidence >= fourthparty.MinConfidence {
			ps = append(ps, e.Provider)
		}
	}
	sort.Strings(ps)
	b, _ := json.Marshal(ps)
	return string(b)
}

// write replaces a subject's edges and records its classification. It
// reports whether the CDNs in front of a host changed.
func write(ctx context.Context, tx *sql.Tx, s subject, edges []fourthparty.Edge, version string, now time.Time) (int, bool, error) {
	rs, err := tx.QueryContext(ctx, `DELETE FROM pqr.fp_edge WHERE subject = $1 AND kind = $2 RETURNING category, provider, confidence::float8`, s.name, s.kind)
	if err != nil {
		return 0, false, err
	}
	var old []fourthparty.Edge
	for rs.Next() {
		var e fourthparty.Edge
		if err := rs.Scan(&e.Category, &e.Provider, &e.Confidence); err != nil {
			rs.Close()
			return 0, false, err
		}
		old = append(old, e)
	}
	rs.Close()
	at := now
	if s.at.Valid {
		at = s.at.Time
	}
	for _, e := range edges {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.fp_edge (subject, kind, category, provider, signal, evidence, confidence, observed_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, s.name, s.kind, string(e.Category), e.Provider, e.Signal, truncate(e.Evidence, 255), e.Confidence, at); err != nil {
			return 0, false, err
		}
	}
	var sig any
	if s.at.Valid {
		sig = s.at.Time
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.fp_subject (subject, kind, signals_at, version, classified_at, edges) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (subject, kind) DO UPDATE SET signals_at = excluded.signals_at, version = excluded.version,
		  classified_at = excluded.classified_at, edges = excluded.edges`, s.name, s.kind, sig, version, now, len(edges)); err != nil {
		return 0, false, err
	}
	return len(edges), s.kind == "host" && cdnSet(old) != cdnSet(edges), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
