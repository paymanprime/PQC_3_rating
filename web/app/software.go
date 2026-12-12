package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/swsig"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Software signatures (Stage 7 plan, "Software signatures"; S-1): where a
// supplier publishes software from, and which algorithms sign it. A
// supplier declares its channels in its portal, seen by every buyer that
// monitors it; a buyer declares one privately for a supplier on its list.
// The probe hosts read each weekly. A channel we could not read says so: it
// is unread, never unsigned.
func (s *Server) softwareRoutes() []Route {
	return []Route{
		{"GET", "/portal/software", SupplierWho, "", s.portalSoftware},
		{"POST", "/portal/software", SupplierWho, "", s.portalSoftwareAdd},
		{"POST", "/portal/software/{id}/remove", SupplierWho, "", s.portalSoftwareRemove},
		{"GET", "/app/suppliers/{id}/software", BuyerRead, "software", s.buyerSoftware},
		{"POST", "/app/suppliers/{id}/software", BuyerWrite, "software", s.buyerSoftwareAdd},
		{"POST", "/app/software/{id}/remove", BuyerWrite, "software", s.buyerSoftwareRemove},
	}
}

type channelRow struct {
	ID, Kind, KindName, Ref, Source string
	Mine                            bool // the viewer declared it and may remove it
	ReadAt                          sql.NullTime
	Outcome, Summary                string
	Result                          *swsig.Result
}

type softwarePage struct {
	SupplierID, Supplier string
	Channels             []channelRow
	Kinds                []string
	KindNames            map[string]string
	CanDeclare           bool
}

func kindNames() map[string]string {
	m := map[string]string{}
	for _, k := range swsig.Kinds {
		m[k] = swsig.KindName(k)
	}
	return m
}

// loadChannels reads the channels the caller sees for a supplier, each with
// its latest read.
func loadChannels(tx *sql.Tx, p tenancy.Principal, supplier string) ([]channelRow, error) {
	rs, err := tx.Query(`SELECT c.id::text, c.kind, c.ref, c.source, (c.tenant_id = $2 OR (c.source = 'supplier' AND c.supplier_id = $3 AND $4)),
		  o.at, coalesce(o.outcome, ''), coalesce(o.detail, '{}')
		FROM pqr.sw_channel c
		LEFT JOIN pqr.target t ON t.host = c.host AND t.port = 443 AND t.protocol = 'swsig' AND t.path = c.path AND t.entity = c.kind
		LEFT JOIN LATERAL (SELECT o.at, o.outcome, o.detail FROM pqr.observation o WHERE o.target_id = t.id AND o.probe = 'SW'
		  ORDER BY o.at DESC LIMIT 1) o ON true
		WHERE c.supplier_id = $1 AND c.removed_at IS NULL ORDER BY c.kind, c.ref`, supplier, nullable(p.Tenant), nullable(p.Supplier), p.Role == tenancy.Supplier)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []channelRow
	for rs.Next() {
		var r channelRow
		var mine sql.NullBool
		var detail []byte
		if err := rs.Scan(&r.ID, &r.Kind, &r.Ref, &r.Source, &mine, &r.ReadAt, &r.Outcome, &detail); err != nil {
			return nil, err
		}
		r.Mine, r.KindName = mine.Bool, swsig.KindName(r.Kind)
		var o monitor.Obs
		if json.Unmarshal(detail, &o) == nil {
			r.Summary = o.Summary
			if f, ok := o.Facts["sw"]; ok {
				b, _ := json.Marshal(f)
				var res swsig.Result
				if json.Unmarshal(b, &res) == nil {
					r.Result = &res
				}
			}
		}
		out = append(out, r)
	}
	return out, rs.Err()
}

func (s *Server) portalSoftware(c *Call) error {
	p := softwarePage{SupplierID: c.P.Supplier, Kinds: swsig.Kinds, KindNames: kindNames(), CanDeclare: true}
	err := c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT name FROM pqr.supplier WHERE id = $1`, c.P.Supplier).Scan(&p.Supplier); err != nil {
			return err
		}
		var err error
		p.Channels, err = loadChannels(tx, c.P, c.P.Supplier)
		return err
	})
	if err != nil {
		return err
	}
	return c.render("software", "Software signatures", p)
}

// declare checks a channel and inserts it as the caller.
func declare(c *Call, tx *sql.Tx, supplier, tenant, source string) (string, error) {
	if err := c.R.ParseForm(); err != nil {
		return "", Bad("The form could not be read.")
	}
	kind, ref := c.R.PostFormValue("kind"), c.R.PostFormValue("ref")
	t, err := swsig.ParseChannel(kind, ref)
	if err != nil {
		return "", Bad("That channel cannot be read: %v.", err)
	}
	var id string
	err = tx.QueryRow(`INSERT INTO pqr.sw_channel (supplier_id, tenant_id, kind, ref, host, path, source, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id::text`, supplier, nullable(tenant), t.Kind, ref, t.Host, t.Path, source, c.P.User).Scan(&id)
	var pe *pq.Error
	switch {
	case errors.As(err, &pe) && pe.Code == "23505":
		return "", Bad("That channel is already declared.")
	case errors.As(err, &pe) && pe.Code == "42501":
		return "", ErrNotFound
	case err != nil:
		return "", err
	}
	return id, tenancy.Audit(c.R.Context(), tx, c.P, "software.declare", "sw_channel:"+id, t.Kind+" "+t.Host+t.Path)
}

func (s *Server) portalSoftwareAdd(c *Call) error {
	err := c.Tx(func(tx *sql.Tx) error {
		_, err := declare(c, tx, c.P.Supplier, "", "supplier")
		return err
	})
	if err != nil {
		return err
	}
	return c.redirect("/portal/software", "Declared. We read it within the week, and every buyer that monitors you sees what signs it.")
}

func removeChannel(c *Call, id, where string) error {
	if !uuidLike(id) {
		return ErrNotFound
	}
	return c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.sw_channel SET removed_at = $2 WHERE id = $1 AND removed_at IS NULL AND `+where, id, time.Now())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "software.remove", "sw_channel:"+id, "")
	})
}

func (s *Server) portalSoftwareRemove(c *Call) error {
	if err := removeChannel(c, c.R.PathValue("id"), "source = 'supplier'"); err != nil {
		return err
	}
	return c.redirect("/portal/software", "Removed.")
}

func (s *Server) buyerSoftware(c *Call) error {
	id := c.R.PathValue("id")
	p := softwarePage{SupplierID: id, Kinds: swsig.Kinds, KindNames: kindNames(), CanDeclare: c.P.Role == tenancy.Owner || c.P.Role == tenancy.Analyst}
	err := c.Tx(func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT coalesce(NULLIF(ts.label, ''), s.name) FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
			WHERE ts.tenant_id = $1 AND ts.supplier_id = $2`, c.P.Tenant, id).Scan(&p.Supplier)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		p.Channels, err = loadChannels(tx, c.P, id)
		return err
	})
	if err != nil {
		return err
	}
	return c.render("software", "Software signatures: "+p.Supplier, p)
}

func (s *Server) buyerSoftwareAdd(c *Call) error {
	id := c.R.PathValue("id")
	err := c.Tx(func(tx *sql.Tx) error {
		var on bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM pqr.tenant_supplier WHERE tenant_id = $1 AND supplier_id = $2)`, c.P.Tenant, id).Scan(&on); err != nil {
			return err
		}
		if !on {
			return ErrNotFound
		}
		_, err := declare(c, tx, id, c.P.Tenant, "buyer")
		return err
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+id+"/software", "Declared for your organisation only. We read it within the week.")
}

func (s *Server) buyerSoftwareRemove(c *Call) error {
	var sup string
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	if err := c.Tx(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT supplier_id::text FROM pqr.sw_channel WHERE id = $1 AND tenant_id = $2`, id, c.P.Tenant).Scan(&sup)
	}); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if err := removeChannel(c, id, "tenant_id IS NOT NULL"); err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+sup+"/software", "Removed.")
}
