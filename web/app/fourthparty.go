package app

import (
	"database/sql"
	"fmt"
	"sort"
	"time"

	"github.com/paymanprime/rating_pqc/fourthparty"
	"github.com/paymanprime/rating_pqc/fourthparty/graph"
)

// The fourth-party graph (Stage 7 plan, "The fourth-party graph"; F-1,
// F-2): the providers behind a buyer's suppliers, by category, with the
// signal and confidence each rests on; concentration views; a what-if that
// re-scores the portfolio for one CDN's change; and a draft export for
// DORA's register of information. Everything here is inferred from public
// observation, and every page says so.
func (s *Server) fourthPartyRoutes() []Route {
	return []Route{
		{"GET", "/app/fourth-parties", BuyerRead, "fourth_parties", s.timed("fourth-parties", s.fourthParties)},
		{"GET", "/app/fourth-parties/suppliers/{id}", BuyerRead, "fourth_parties", s.fourthPartySupplier},
		{"GET", "/app/fourth-parties/whatif", BuyerRead, "fourth_parties", s.timed("whatif", s.fourthPartyWhatIf)},
		{"GET", "/app/fourth-parties/register.csv", BuyerRead, "fourth_parties", s.timed("register", s.fourthPartyRegister)},
	}
}

// timed logs how long a portfolio-wide view took ("portfolio view", view,
// ms): the read-replica decision rests on its 95th percentile over a week
// (docs/runbooks/fourth-parties.md).
func (s *Server) timed(view string, h func(*Call) error) func(*Call) error {
	return func(c *Call) error {
		start := time.Now()
		err := h(c)
		if s.Log != nil {
			s.Log.Info("portfolio view", "view", view, "ms", time.Since(start).Milliseconds(), "replica", s.Replica != nil)
		}
		return err
	}
}

type fpSupplierRow struct {
	ID, Name  string
	Tier      int
	Providers map[fourthparty.Category][]string
	Edges     int
}

type fpProvider struct {
	Provider, Name string
	Suppliers      int
	Fact           *fourthparty.ProviderFact
}

type fourthPartiesPage struct {
	Views      []fourthparty.View
	Names      map[fourthparty.Category]string
	Suppliers  []fpSupplierRow
	Without    int // suppliers with no edge yet
	CDNs       []fpProvider
	Lag        time.Duration
	Categories []fourthparty.Category
}

func (s *Server) fourthParties(c *Call) error {
	var sups []graph.Supplier
	var edges []graph.Edge
	lag, err := c.ReadTx(func(tx *sql.Tx) error {
		var err error
		sups, edges, err = graph.Portfolio(c.R.Context(), tx, c.P.Tenant)
		return err
	})
	if err != nil {
		return err
	}
	facts, err := fourthparty.Providers()
	if err != nil {
		return err
	}
	p := fourthPartiesPage{Views: graph.Views(sups, edges), Lag: lag, Categories: fourthparty.Categories, Names: map[fourthparty.Category]string{}}
	for _, cat := range fourthparty.Categories {
		p.Names[cat] = fourthparty.CategoryName(cat)
	}
	by := map[string]*fpSupplierRow{}
	for _, x := range sups {
		by[x.ID] = &fpSupplierRow{ID: x.ID, Name: x.Name, Tier: x.Tier, Providers: map[fourthparty.Category][]string{}}
	}
	cdn := map[string]map[string]bool{}
	for _, e := range edges {
		r := by[e.Supplier]
		if r == nil || e.Confidence < fourthparty.MinConfidence {
			continue
		}
		r.Edges++
		found := false
		for _, x := range r.Providers[e.Category] {
			found = found || x == e.Provider
		}
		if !found {
			r.Providers[e.Category] = append(r.Providers[e.Category], e.Provider)
		}
		if e.Category == fourthparty.CDN {
			if cdn[e.Provider] == nil {
				cdn[e.Provider] = map[string]bool{}
			}
			cdn[e.Provider][e.Supplier] = true
		}
	}
	for _, x := range sups {
		r := by[x.ID]
		if r.Edges == 0 {
			p.Without++
			continue
		}
		p.Suppliers = append(p.Suppliers, *r)
	}
	for prov, ss := range cdn {
		fp := fpProvider{Provider: prov, Name: prov, Suppliers: len(ss)}
		if f, ok := facts[prov]; ok {
			fp.Name, fp.Fact = f.Name, &f
		}
		p.CDNs = append(p.CDNs, fp)
	}
	sort.Slice(p.CDNs, func(i, j int) bool {
		if p.CDNs[i].Suppliers != p.CDNs[j].Suppliers {
			return p.CDNs[i].Suppliers > p.CDNs[j].Suppliers
		}
		return p.CDNs[i].Provider < p.CDNs[j].Provider
	})
	return c.render("fourth_parties", "Fourth parties", p)
}

type fpSupplierPage struct {
	ID, Name string
	Edges    []graph.Edge
	Facts    map[string]fourthparty.ProviderFact
	Names    map[fourthparty.Category]string
	Min      float64
}

func (s *Server) fourthPartySupplier(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	var sups []graph.Supplier
	var edges []graph.Edge
	if _, err := c.ReadTx(func(tx *sql.Tx) error {
		var err error
		sups, edges, err = graph.Portfolio(c.R.Context(), tx, c.P.Tenant)
		return err
	}); err != nil {
		return err
	}
	p := fpSupplierPage{ID: id, Names: map[fourthparty.Category]string{}, Min: fourthparty.MinConfidence}
	for _, x := range sups {
		if x.ID == id {
			p.Name = x.Name
		}
	}
	if p.Name == "" {
		return ErrNotFound
	}
	for _, e := range edges {
		if e.Supplier == id {
			p.Edges = append(p.Edges, e)
		}
	}
	for _, cat := range fourthparty.Categories {
		p.Names[cat] = fourthparty.CategoryName(cat)
	}
	var err error
	if p.Facts, err = fourthparty.Providers(); err != nil {
		return err
	}
	return c.render("fourth_party_supplier", "Fourth parties: "+p.Name, p)
}

type fpWhatIfPage struct {
	*graph.WhatIfResult
	Name string
	Lag  time.Duration
}

func (s *Server) fourthPartyWhatIf(c *Call) error {
	prov := c.R.URL.Query().Get("provider")
	ch := fourthparty.Change(c.R.URL.Query().Get("change"))
	if prov == "" || len(prov) > 64 || (ch != fourthparty.HybridOff && ch != fourthparty.HybridOn) {
		return Bad("Choose a CDN and whether it turns hybrid key exchange off or on.")
	}
	var res *graph.WhatIfResult
	lag, err := c.ReadTx(func(tx *sql.Tx) error {
		var err error
		res, err = graph.WhatIf(c.R.Context(), tx, c.P.Tenant, prov, ch)
		return err
	})
	if err != nil {
		return err
	}
	name := prov
	if facts, err := fourthparty.Providers(); err == nil {
		if f, ok := facts[prov]; ok {
			name = f.Name
		}
	}
	return c.render("fourth_party_whatif", fmt.Sprintf("What if %s turned hybrid key exchange %s", name, ch), fpWhatIfPage{res, name, lag})
}

func (s *Server) fourthPartyRegister(c *Call) error {
	var sups []graph.Supplier
	var edges []graph.Edge
	if _, err := c.ReadTx(func(tx *sql.Tx) error {
		var err error
		sups, edges, err = graph.Portfolio(c.R.Context(), tx, c.P.Tenant)
		return err
	}); err != nil {
		return err
	}
	facts, err := fourthparty.Providers()
	if err != nil {
		return err
	}
	c.W.Header().Set("Content-Type", "text/csv; charset=utf-8")
	c.W.Header().Set("Content-Disposition", `attachment; filename="fourth-parties-draft.csv"`)
	return graph.WriteRegister(c.W, sups, edges, facts)
}
