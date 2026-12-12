// Package ctingest follows Static CT API logs directly (Stage 7 plan,
// "Reading CT logs directly"; C-1): names tiles where a log serves them,
// data tiles where it does not, each tile read at the width its path
// declares, every name matched against the monitored suppliers' registered
// domains. Until the decision it runs in shadow beside the certificate-
// search API, and a daily comparison records what the API found that
// ingestion did not.
//
// Ingestion finds hostnames to probe; nothing is rated on its word alone.
// Every name still resolves, passes the deny list and is attributed before
// a probe connects. Tiles are not checked against the signed tree head here:
// a log that served false entries could only make us look at a name under a
// domain we already monitor.
package ctingest

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/ctmatch"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Job kinds.
const (
	KindIngest  = "ct_ingest"  // every minute: read new tiles of every active log
	KindCompare = "ct_compare" // daily: the shadow comparison with the API
)

// Limits on what one response may be: a data tile of 256 entries is about
// 0.5 MB with real certificates; a names tile far less.
const (
	MaxDataTile  = 32 << 20
	MaxNamesTile = 8 << 20
	MaxTilesRun  = 240 // per log per run: about 61,000 entries a minute
	Lease        = 10 * time.Minute
)

// Ingester reads the logs.
type Ingester struct {
	DB       *sql.DB
	Client   *http.Client
	MaxTiles int
	Now      func() time.Time
	Metric   func(ctx context.Context, name string, v float64)
	Log      *slog.Logger
}

func (in *Ingester) now() time.Time {
	if in.Now != nil {
		return in.Now()
	}
	return time.Now()
}

func (in *Ingester) log() *slog.Logger {
	if in.Log != nil {
		return in.Log
	}
	return slog.Default()
}

func (in *Ingester) metric(ctx context.Context, name string, v float64) {
	if in.Metric != nil {
		in.Metric(ctx, name, v)
	}
}

// Register adds the job kinds; c may be nil (no comparison).
func (in *Ingester) Register(q *jobq.Queue, c *Comparer) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindIngest] = jobq.Kind{Timeout: Lease - time.Minute, Handler: func(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
		_, err := in.Run(ctx)
		return err
	}}
	if c != nil {
		q.Kinds[KindCompare] = jobq.Kind{Timeout: time.Hour, Handler: func(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
			_, err := c.Run(ctx)
			return err
		}}
	}
}

// Schedule queues this minute's ingestion and today's comparison.
func (in *Ingester) Schedule(ctx context.Context) error {
	now := in.now().UTC()
	if _, err := jobq.Insert(ctx, in.DB, KindIngest, now.Format("2006-01-02T15:04"), struct{}{}, now); err != nil {
		return err
	}
	_, err := jobq.Insert(ctx, in.DB, KindCompare, now.Format("2006-01-02"), struct{}{}, now.Truncate(24*time.Hour).Add(5*time.Hour))
	return err
}

// Stats is one run.
type Stats struct {
	Logs, Tiles, Entries, Hits, New int
	Bytes                           int64
	Lag                             uint64 // the largest backlog, in entries
	Errors                          []string
}

type logRow struct {
	id               int
	name, url, names string
	position         sql.NullInt64
}

// Run reads every active log once, as far as MaxTiles allows.
func (in *Ingester) Run(ctx context.Context) (Stats, error) {
	var st Stats
	var m *ctmatch.Matcher
	var logs []logRow
	err := tenancy.Tx(ctx, in.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT domain, supplier_id::text FROM pqr.ct_domains()`)
		if err != nil {
			return err
		}
		doms := map[string]string{}
		for rs.Next() {
			var d, s string
			if err := rs.Scan(&d, &s); err != nil {
				rs.Close()
				return err
			}
			doms[d] = s
		}
		rs.Close()
		m = ctmatch.NewMatcher(doms)
		rs, err = tx.QueryContext(ctx, `UPDATE pqr.ct_log SET leased_until = now() + $1::interval
			WHERE state = 'active' AND (leased_until IS NULL OR leased_until < now())
			RETURNING id, name, url, names, position`, fmt.Sprintf("%d seconds", int(Lease.Seconds())))
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var l logRow
			if err := rs.Scan(&l.id, &l.name, &l.url, &l.names, &l.position); err != nil {
				return err
			}
			logs = append(logs, l)
		}
		return rs.Err()
	})
	if err != nil {
		return st, err
	}
	for _, l := range logs {
		st.Logs++
		if err := in.follow(ctx, l, m, &st); err != nil {
			st.Errors = append(st.Errors, l.name+": "+err.Error())
			in.log().Warn("CT log read failed", "log", l.name, "err", err)
			_ = tenancy.Tx(ctx, in.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `UPDATE pqr.ct_log SET leased_until = NULL, last_error = $2 WHERE id = $1`, l.id, truncate(err.Error(), 500))
				return err
			})
		}
	}
	in.metric(ctx, "CTEntriesRead", float64(st.Entries))
	in.metric(ctx, "CTBytes", float64(st.Bytes))
	in.metric(ctx, "CTLagEntries", float64(st.Lag))
	in.metric(ctx, "CTHostsFound", float64(st.New))
	in.metric(ctx, "CTLogErrors", float64(len(st.Errors)))
	return st, nil
}

// hit is one name found, with its entry.
type hit struct {
	host, supplier string
	index          uint64
	at             time.Time
}

func (in *Ingester) follow(ctx context.Context, l logRow, m *ctmatch.Matcher, st *Stats) error {
	b, err := in.get(ctx, l.url+"/checkpoint", 1<<16)
	if err != nil {
		return fmt.Errorf("checkpoint: %w", err)
	}
	logBytes := int64(len(b))
	cp, err := ctmatch.ParseCheckpoint(b)
	if err != nil {
		return err
	}
	started := false
	pos := uint64(0)
	if l.position.Valid {
		pos = uint64(l.position.Int64)
	} else {
		// Follow from now: the full tiles from here on. History is the API's.
		pos, started = cp.Size/ctmatch.TileWidth*ctmatch.TileWidth, true
	}
	if pos > cp.Size {
		return fmt.Errorf("the log's tree shrank: position %d, size %d", pos, cp.Size)
	}
	limit := in.MaxTiles
	if limit == 0 {
		limit = MaxTilesRun
	}
	names := l.names
	var hits []hit
	tiles := 0
	read := uint64(0)
	for tiles < limit && pos+ctmatch.TileWidth <= cp.Size {
		n := pos / ctmatch.TileWidth
		var got []hit
		var size int
		if names != "no" {
			got, size, err = in.namesTile(ctx, l.url, n, m)
			if errors.Is(err, errNotFound) && names == "auto" {
				names, err = "no", nil // this log serves no names tiles: data tiles from here on
			}
			if err != nil {
				return fmt.Errorf("names tile %d: %w", n, err)
			}
		}
		if names == "no" {
			got, size, err = in.dataTile(ctx, l.url, n, m)
			if err != nil {
				return fmt.Errorf("data tile %d: %w", n, err)
			}
		} else if names == "auto" {
			names = "yes"
		}
		logBytes += int64(size)
		hits = append(hits, got...)
		pos += ctmatch.TileWidth
		read += ctmatch.TileWidth
		tiles++
	}
	st.Tiles += tiles
	st.Entries += int(read)
	st.Bytes += logBytes
	if lag := cp.Size - pos; lag > st.Lag {
		st.Lag = lag
	}
	st.Hits += len(hits)
	return tenancy.Tx(ctx, in.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		for _, h := range hits {
			res, err := tx.ExecContext(ctx, `INSERT INTO pqr.ct_found (host, supplier_id, log_id, entry_index, entry_time) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (host, supplier_id) DO NOTHING`, h.host, h.supplier, l.id, int64(h.index), h.at)
			var pe *pq.Error
			if errors.As(err, &pe) && pe.Code == "23503" {
				continue // the supplier was purged since the run began
			}
			if err != nil {
				return err
			}
			if k, _ := res.RowsAffected(); k > 0 {
				st.New++
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE pqr.ct_log SET position = $2, tree_size = $3, checked_at = now(), names = $4,
			started_at = CASE WHEN $5 THEN now() ELSE started_at END, bytes = bytes + $6, last_error = '', leased_until = NULL WHERE id = $1`,
			l.id, int64(pos), int64(cp.Size), names, started, logBytes)
		return err
	})
}

var errNotFound = errors.New("not served")

func (in *Ingester) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pqr-ct-ingest/1")
	c := in.Client
	if c == nil {
		c = &http.Client{Timeout: time.Minute}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("response too large")
	}
	return b, nil
}

func normalize(name string) (string, bool) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(name, "*."), "."))
	if h == "" || len(h) > 253 || strings.ContainsAny(h, " /:*@") {
		return "", false
	}
	return h, true
}

func (in *Ingester) namesTile(ctx context.Context, base string, n uint64, m *ctmatch.Matcher) ([]hit, int, error) {
	b, err := in.get(ctx, base+"/"+ctmatch.TilePath("names", n, ctmatch.TileWidth), MaxNamesTile)
	if err != nil {
		return nil, 0, err
	}
	ns, err := ctmatch.NamesTile(bytes.NewReader(b))
	if err != nil {
		return nil, len(b), err
	}
	if len(ns) != ctmatch.TileWidth {
		return nil, len(b), fmt.Errorf("%d entries, width %d", len(ns), ctmatch.TileWidth)
	}
	now := in.now()
	var out []hit
	for i, names := range ns {
		out = append(out, match(m, names, n*ctmatch.TileWidth+uint64(i), now)...)
	}
	return out, len(b), nil
}

func (in *Ingester) dataTile(ctx context.Context, base string, n uint64, m *ctmatch.Matcher) ([]hit, int, error) {
	b, err := in.get(ctx, base+"/"+ctmatch.TilePath("data", n, ctmatch.TileWidth), MaxDataTile)
	if err != nil {
		return nil, 0, err
	}
	es, err := ctmatch.ParseDataTile(b, n*ctmatch.TileWidth, ctmatch.TileWidth)
	if err != nil {
		return nil, len(b), err
	}
	var out []hit
	for _, e := range es {
		names, err := ctmatch.Names(e.Cert)
		if err != nil {
			continue
		}
		out = append(out, match(m, names, e.Index, time.UnixMilli(int64(e.Timestamp)))...)
	}
	return out, len(b), nil
}

// match keeps each name under a monitored domain, once per entry.
func match(m *ctmatch.Matcher, names []string, index uint64, at time.Time) []hit {
	var out []hit
	seen := map[string]bool{}
	for _, nm := range names {
		h, ok := normalize(nm)
		if !ok || seen[h] {
			continue
		}
		if s, ok := m.Match(h); ok {
			seen[h] = true
			out = append(out, hit{host: h, supplier: s, index: index, at: at})
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
