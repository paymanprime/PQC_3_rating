package graph

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/fourthparty"
	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/score"
)

// Supplier is one supplier of a buyer's portfolio.
type Supplier struct {
	ID, Name, Domain string
	Tier             int
}

// Edge is an edge as a buyer sees it: which supplier it belongs to, and
// what it rests on.
type Edge struct {
	fourthparty.Edge
	Kind       string    // host, zone or idp
	ObservedAt time.Time // the newest signal
}

// Portfolio reads a buyer's suppliers and the edges of the hosts, zones and
// identity providers it sees for them, under the caller's principal (a
// buyer's): its own declared endpoints and the discovered ones, never
// another buyer's, and none it has excluded.
func Portfolio(ctx context.Context, tx *sql.Tx, tenant string) ([]Supplier, []Edge, error) {
	rs, err := tx.QueryContext(ctx, `SELECT ts.supplier_id::text, coalesce(NULLIF(ts.label, ''), s.name), s.domain, ts.tier
		FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id WHERE ts.tenant_id = $1 ORDER BY 2, 1`, tenant)
	if err != nil {
		return nil, nil, err
	}
	var sups []Supplier
	for rs.Next() {
		var s Supplier
		if err := rs.Scan(&s.ID, &s.Name, &s.Domain, &s.Tier); err != nil {
			rs.Close()
			return nil, nil, err
		}
		sups = append(sups, s)
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return nil, nil, err
	}
	rs, err = tx.QueryContext(ctx, `SELECT x.supplier_id::text, f.subject, f.kind, f.category, f.provider, f.signal, f.evidence, f.confidence::float8, f.observed_at
		FROM (
		  SELECT DISTINCT e.supplier_id, e.host AS subject, 'host' AS kind FROM pqr.endpoint e
		    JOIN pqr.tenant_supplier ts ON ts.tenant_id = $1 AND ts.supplier_id = e.supplier_id
		   WHERE e.removed_at IS NULL AND (e.tenant_id IS NULL OR e.tenant_id = $1)
		     AND NOT EXISTS (SELECT 1 FROM pqr.endpoint_exclusion x WHERE x.tenant_id = $1 AND x.endpoint_id = e.id)
		  UNION SELECT s.id, s.domain, 'zone' FROM pqr.supplier s JOIN pqr.tenant_supplier ts ON ts.tenant_id = $1 AND ts.supplier_id = s.id
		  UNION SELECT i.supplier_id, substring(i.url FROM '^https://([^/:]+)'), 'idp' FROM pqr.idp i
		    JOIN pqr.tenant_supplier ts ON ts.tenant_id = $1 AND ts.supplier_id = i.supplier_id
		   WHERE i.kind = 'oidc' AND i.removed_at IS NULL AND (i.tenant_id IS NULL OR i.tenant_id = $1)
		) x JOIN pqr.fp_edge f ON f.subject = x.subject AND f.kind = x.kind
		ORDER BY 1, f.category, f.provider, f.subject`, tenant)
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	var edges []Edge
	for rs.Next() {
		var e Edge
		var cat string
		if err := rs.Scan(&e.Supplier, &e.Host, &e.Kind, &cat, &e.Provider, &e.Signal, &e.Evidence, &e.Confidence, &e.ObservedAt); err != nil {
			return nil, nil, err
		}
		e.Category = fourthparty.Category(cat)
		edges = append(edges, e)
	}
	return sups, edges, rs.Err()
}

func plain(es []Edge) []fourthparty.Edge {
	out := make([]fourthparty.Edge, len(es))
	for i, e := range es {
		out[i] = e.Edge
	}
	return out
}

// Views are a buyer's concentration views: per category, each provider's
// tier-weighted share (a supplier using two providers in a category counts
// half to each), the Herfindahl-Hirschman index, and how many suppliers
// rely on the largest provider alone. Edges below MinConfidence are left out.
func Views(sups []Supplier, edges []Edge) []fourthparty.View {
	fs := make([]fourthparty.Supplier, len(sups))
	for i, s := range sups {
		fs[i] = fourthparty.Supplier{ID: s.ID, Tier: s.Tier}
	}
	return fourthparty.Concentration(plain(edges), fs, fourthparty.MinConfidence)
}

// Impact is one supplier's what-if: its rating now, and with the change.
type Impact struct {
	Supplier, Name        string
	Endpoints             int
	Before, After         float64
	BandBefore, BandAfter string
	Method, Profile       string
	RatedAt               time.Time
}

// WhatIfResult is the answer, with what it rests on.
type WhatIfResult struct {
	Provider   string
	Change     fourthparty.Change
	Behind     int // suppliers with an endpoint behind the provider
	Unrated    int // of those, without a rating to start from
	Impacts    []Impact
	Fell, Rose int
	Bands      int
	MeanChange float64
	Worst      float64
}

// WhatIf re-scores, for each supplier with an endpoint behind the CDN
// provider, its latest rating's snapshot with those endpoints' key
// exchange changed (Stage 7 plan, "What-if re-scoring"), under the method
// and profile that rating used. The rating itself is the "before": it
// recomputes bit for bit. Nothing is stored.
func WhatIf(ctx context.Context, tx *sql.Tx, tenant, provider string, change fourthparty.Change) (*WhatIfResult, error) {
	if change != fourthparty.HybridOff && change != fourthparty.HybridOn {
		return nil, fmt.Errorf("fourth parties: change %q", change)
	}
	sups, edges, err := Portfolio(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, s := range sups {
		names[s.ID] = s.Name
	}
	behind := fourthparty.Behind(plain(edges), fourthparty.MinConfidence)[provider]
	res := &WhatIfResult{Provider: provider, Change: change}
	bySup := map[string]map[string]bool{}
	for k := range behind {
		if bySup[k.Supplier] == nil {
			bySup[k.Supplier] = map[string]bool{}
		}
		bySup[k.Supplier][k.Host] = true
	}
	res.Behind = len(bySup)
	if len(bySup) == 0 {
		return res, nil
	}
	ids := make([]string, 0, len(bySup))
	for id := range bySup {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (r.supplier_id) r.supplier_id::text, r.score::float8, r.band, r.method, r.profile, r.profile_hash,
		  r.computed_at, b.body
		FROM pqr.rating r JOIN pqr.rating_snapshot b ON b.id = r.snapshot
		WHERE r.tenant_id = $1 AND r.supplier_id::text = ANY($2) ORDER BY r.supplier_id, r.computed_at DESC`, tenant, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	type rated struct {
		sup, band, method, profile, hash string
		score                            float64
		at                               time.Time
		snap                             score.Snapshot
	}
	var rows []rated
	for rs.Next() {
		var x rated
		var body []byte
		if err := rs.Scan(&x.sup, &x.score, &x.band, &x.method, &x.profile, &x.hash, &x.at, &body); err != nil {
			rs.Close()
			return nil, err
		}
		if err := json.Unmarshal(body, &x.snap); err != nil {
			rs.Close()
			return nil, err
		}
		rows = append(rows, x)
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return nil, err
	}
	res.Unrated = len(bySup) - len(rows)
	profiles := map[string]*score.Profile{}
	for _, x := range rows {
		p, ok := profiles[x.profile+"|"+x.hash]
		if !ok {
			if p, err = profileadmin.LoadRated(ctx, tx, x.profile, x.hash); err != nil {
				return nil, err
			}
			profiles[x.profile+"|"+x.hash] = p
		}
		m, err := score.LookupMethod(x.method)
		if err != nil {
			return nil, err
		}
		keys := map[fourthparty.HostKey]bool{}
		for h := range bySup[x.sup] {
			keys[fourthparty.HostKey{Supplier: x.snap.ID, Host: h}] = true
		}
		imp, err := fourthparty.WhatIf([]score.Snapshot{x.snap}, keys, change, func(string) *score.Profile { return p }, m)
		if err != nil {
			return nil, err
		}
		if len(imp) == 0 {
			continue // no TLS endpoint behind it in the rated snapshot
		}
		i := imp[0]
		res.Impacts = append(res.Impacts, Impact{Supplier: x.sup, Name: names[x.sup], Endpoints: i.Endpoints, Before: i.Before, After: i.After,
			BandBefore: i.BandBefore, BandAfter: i.BandAfter, Method: x.method, Profile: x.profile, RatedAt: x.at})
	}
	sort.SliceStable(res.Impacts, func(i, j int) bool {
		a, b := res.Impacts[i], res.Impacts[j]
		da, db := a.After-a.Before, b.After-b.Before
		if change == fourthparty.HybridOn {
			da, db = -da, -db
		}
		if da != db {
			return da < db
		}
		return a.Name < b.Name
	})
	var sum float64
	for _, i := range res.Impacts {
		d := i.After - i.Before
		sum += d
		if d < -1e-9 {
			res.Fell++
		} else if d > 1e-9 {
			res.Rose++
		}
		if i.BandBefore != i.BandAfter {
			res.Bands++
		}
		if (change == fourthparty.HybridOff && d < res.Worst) || (change == fourthparty.HybridOn && d > res.Worst) {
			res.Worst = d
		}
	}
	if len(res.Impacts) > 0 {
		res.MeanChange = sum / float64(len(res.Impacts))
	}
	return res, nil
}

// RegisterHeader explains what the register export is, as its first lines.
var RegisterHeader = []string{
	"# Draft for the register of information (DORA): providers our probes see behind your suppliers' public endpoints.",
	"# Inferred from public observation, not from contracts: an edge says a name resolves into a provider's network, not that a contract exists.",
	"# Each row carries the signal and confidence it rests on. None is a subcontractor until you confirm it.",
}

// WriteRegister writes the draft export as CSV: one row per supplier,
// provider and category, at the highest confidence any of its subjects
// gives, with the signals and evidence behind it.
func WriteRegister(w io.Writer, sups []Supplier, edges []Edge, facts map[string]fourthparty.ProviderFact) error {
	for _, l := range RegisterHeader {
		if _, err := io.WriteString(w, l+"\n"); err != nil {
			return err
		}
	}
	byID := map[string]Supplier{}
	for _, s := range sups {
		byID[s.ID] = s
	}
	type key struct{ sup, cat, prov string }
	type row struct {
		conf     float64
		conflict bool
		signals  map[string]bool
		evidence []string
		at       time.Time
	}
	rows := map[key]*row{}
	var keys []key
	for _, e := range edges {
		k := key{e.Supplier, string(e.Category), e.Provider}
		r := rows[k]
		if r == nil {
			r = &row{signals: map[string]bool{}}
			rows[k] = r
			keys = append(keys, k)
		}
		if e.Confidence > r.conf {
			r.conf = e.Confidence
		}
		r.conflict = r.conflict || e.Conflict()
		r.signals[e.Signal] = true
		if len(r.evidence) < 3 {
			r.evidence = append(r.evidence, e.Host+": "+e.Evidence)
		}
		if e.ObservedAt.After(r.at) {
			r.at = e.ObservedAt
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if byID[a.sup].Name != byID[b.sup].Name {
			return byID[a.sup].Name < byID[b.sup].Name
		}
		if a.cat != b.cat {
			return a.cat < b.cat
		}
		return a.prov < b.prov
	})
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"supplier", "supplier_domain", "tier", "provider", "provider_name", "category", "rank_in_chain",
		"signals", "evidence", "confidence", "conflicting_signal", "observed_at", "status"}); err != nil {
		return err
	}
	for _, k := range keys {
		r := rows[k]
		s := byID[k.sup]
		var sig []string
		for x := range r.signals {
			sig = append(sig, x)
		}
		sort.Strings(sig)
		name := k.prov
		if f, ok := facts[k.prov]; ok {
			name = f.Name
		}
		ev, _ := json.Marshal(r.evidence)
		if err := cw.Write([]string{s.Name, s.Domain, strconv.Itoa(s.Tier), k.prov, name, fourthparty.CategoryName(fourthparty.Category(k.cat)), "2",
			joinComma(sig), string(ev), strconv.FormatFloat(r.conf, 'f', 2, 64), strconv.FormatBool(r.conflict),
			r.at.UTC().Format(time.RFC3339), "inferred; confirm before filing"}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func joinComma(xs []string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}
