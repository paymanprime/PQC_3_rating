package ctingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/ctmatch"
	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

const (
	tA = "7e000000-0000-4000-8000-00000000000a"
	s1 = "50000000-0000-4000-8000-000000000001"
	s2 = "50000000-0000-4000-8000-000000000002"
)

// fakeLog is a Static CT API log: a checkpoint, data tiles, and names tiles
// when names is set.
type fakeLog struct {
	mu      sync.Mutex
	entries [][]string // each entry's names
	names   bool
	served  map[string]int
}

func (f *fakeLog) cert(t *testing.T, names []string) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (f *fakeLog) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p := strings.TrimPrefix(r.URL.Path, "/log/")
		if strings.HasPrefix(p, "tile/data") {
			f.served["tile/data"]++
		}
		if p == "checkpoint" {
			fmt.Fprintf(w, "fake.example/log\n%d\n%s\n\n— fake.example/log AAAA\n", len(f.entries), base64.StdEncoding.EncodeToString(make([]byte, 32)))
			return
		}
		for n := 0; n*256 < len(f.entries); n++ {
			es := f.entries[n*256 : min((n+1)*256, len(f.entries))]
			if len(es) < 256 {
				break
			}
			switch p {
			case ctmatch.TilePath("names", uint64(n), 256):
				if !f.names {
					http.NotFound(w, r)
					return
				}
				var b bytes.Buffer
				zw := gzip.NewWriter(&b)
				for _, e := range es {
					j, _ := json.Marshal(map[string][]string{"DNS": e})
					zw.Write(append(j, '\n'))
				}
				zw.Close()
				w.Write(b.Bytes())
				return
			case ctmatch.TilePath("data", uint64(n), 256):
				var ents []ctmatch.Entry
				for _, names := range es {
					ents = append(ents, ctmatch.Entry{Timestamp: uint64(time.Now().UnixMilli()), Cert: f.cert(t, names), Chain: 1})
				}
				w.Write(ctmatch.Marshal(ents, func(ctmatch.Entry) []byte { return nil }))
				return
			}
		}
		http.NotFound(w, r)
	})
}

func (f *fakeLog) add(n int, planted map[int][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	base := len(f.entries)
	for i := 0; i < n; i++ {
		if p, ok := planted[base+i]; ok {
			f.entries = append(f.entries, p)
			continue
		}
		f.entries = append(f.entries, []string{fmt.Sprintf("host%d.unrelated.example", base+i)})
	}
}

type fakeAPI struct {
	issuances map[string][]ctsearch.Issuance
}

func (a fakeAPI) Domain(_ context.Context, d string) (ctsearch.Result, error) {
	return ctsearch.Result{Query: d, Issuances: a.issuances[d]}, nil
}
func (a fakeAPI) Host(context.Context, string) (ctsearch.Result, error) {
	return ctsearch.Result{}, nil
}

// TestIngest (X-06's CT tile part): a log without names tiles is read from
// its data tiles; one with them, from names tiles; reading starts at the
// tile boundary before the first checkpoint and follows only full tiles;
// names under monitored domains are kept once, wildcards as their base;
// a look-alike is not; the shadow comparison records what the API found
// that ingestion did not; the decision waits for 60 days of shadow.
func TestIngest(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'A')`, tA)
	x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, 'monitoring', true, 't')`, tA)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Bank', 'bank.example'), ($2, 'Other', 'other.example')`, s1, s2)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $2, 1)`, tA, s1)

	data, names := &fakeLog{served: map[string]int{}}, &fakeLog{served: map[string]int{}, names: true}
	data.add(300, nil) // a partial tile at the start: reading begins at entry 256
	names.add(256, nil)
	srvD, srvN := httptest.NewTLSServer(data.handler(t)), httptest.NewTLSServer(names.handler(t))
	defer srvD.Close()
	defer srvN.Close()
	x(`INSERT INTO pqr.ct_log (name, url, created_by) VALUES ('data-only', $1, 't'), ('with-names', $2, 't')`, srvD.URL+"/log", srvN.URL+"/log")
	client := srvD.Client()
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(srvN.Certificate())
	now := time.Now()
	in := &Ingester{DB: app, Client: client, Now: func() time.Time { return now }}
	ctx := context.Background()
	st, err := in.Run(ctx)
	if err != nil || st.Logs != 2 || st.Tiles != 0 || len(st.Errors) != 0 {
		t.Fatalf("first run: %+v %v", st, err)
	}
	var pos int64
	_ = su.QueryRow(`SELECT position FROM pqr.ct_log WHERE name = 'data-only'`).Scan(&pos)
	if pos != 256 {
		t.Fatalf("data-only starts at %d, want the tile boundary 256", pos)
	}
	// New entries: names under bank.example, a wildcard, a look-alike, and
	// a supplier nobody monitors.
	data.add(512-300, map[int][]string{300: {"api.bank.example"}, 400: {"*.files.bank.example", "files.bank.example"}, 450: {"bank.example.evil.test"},
		460: {"www.other.example"}})
	names.add(256, map[int][]string{300: {"API.Bank.Example."}, 301: {"portal.bank.example"}})
	st, err = in.Run(ctx)
	if err != nil || st.Tiles != 2 || st.Entries != 512 || st.New != 3 || len(st.Errors) != 0 {
		t.Fatalf("second run: %+v %v", st, err)
	}
	got := map[string]bool{}
	rs, _ := su.Query(`SELECT host FROM pqr.ct_found`)
	for rs.Next() {
		var h string
		_ = rs.Scan(&h)
		got[h] = true
	}
	rs.Close()
	if !got["api.bank.example"] || !got["files.bank.example"] || !got["portal.bank.example"] || len(got) != 3 {
		t.Errorf("found %v", got)
	}
	var mode string
	_ = su.QueryRow(`SELECT names FROM pqr.ct_log WHERE name = 'data-only'`).Scan(&mode)
	if mode != "no" {
		t.Errorf("a log without names tiles is marked %q", mode)
	}
	_ = su.QueryRow(`SELECT names FROM pqr.ct_log WHERE name = 'with-names'`).Scan(&mode)
	if mode != "yes" {
		t.Errorf("a log with names tiles is marked %q", mode)
	}
	if names.served["tile/data"] != 0 {
		t.Error("data tiles were read from a log that serves names tiles")
	}
	// A leased log is not read twice at once.
	x(`UPDATE pqr.ct_log SET leased_until = now() + interval '5 minutes' WHERE name = 'with-names'`)
	if st, _ := in.Run(ctx); st.Logs != 1 {
		t.Errorf("a leased log was read: %+v", st)
	}

	// The comparison: the API found two recent names, one ingestion had.
	x(`UPDATE pqr.ct_log SET started_at = now() - interval '61 days', leased_until = NULL`)
	old := now.Add(-5 * 24 * time.Hour)
	api := fakeAPI{issuances: map[string][]ctsearch.Issuance{"bank.example": {
		{DNSNames: []string{"api.bank.example"}, NotBefore: old}, {DNSNames: []string{"*.vpn.bank.example"}, NotBefore: old},
		{DNSNames: []string{"ancient.bank.example"}, NotBefore: now.Add(-90 * 24 * time.Hour)}}}}
	c := &Comparer{DB: app, API: api, Now: func() time.Time { return now }}
	cs, err := c.Run(ctx)
	if err != nil || cs.Domains != 1 || cs.APINames != 2 || cs.Found != 1 || cs.Missing != 1 {
		t.Fatalf("comparison: %+v %v", cs, err)
	}
	d, err := Decide(ctx, app, now)
	if err != nil || d.Replace || len(d.Missing) != 1 || d.Missing[0] != "bank.example: vpn.bank.example" {
		t.Fatalf("decision with a miss: %+v %v", d, err)
	}
	// Ingestion catches up; the next comparison finds everything.
	x(`INSERT INTO pqr.ct_found (host, supplier_id, log_id, entry_index, entry_time) SELECT 'vpn.bank.example', $1, id, 9, now() FROM pqr.ct_log LIMIT 1`, s1)
	x(`DELETE FROM pqr.ct_compare`)
	if cs, err := c.Run(ctx); err != nil || cs.Missing != 0 {
		t.Fatalf("second comparison: %+v %v", cs, err)
	}
	if d, err := Decide(ctx, app, now); err != nil || !d.Replace {
		t.Fatalf("decision: %+v %v", d, err)
	}
	// Not before 60 days of shadow.
	x(`UPDATE pqr.ct_log SET started_at = now() - interval '40 days'`)
	if d, err := Decide(ctx, app, now); err != nil || d.Replace || !strings.Contains(d.Why, "needs 60") {
		t.Fatalf("early decision: %+v %v", d, err)
	}
}

// TestSource: discovery's certificate search follows ct_source.
func TestSource(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	for _, q := range []string{`INSERT INTO pqr.supplier (id, name, domain) VALUES ('` + s1 + `', 'Bank', 'bank.example')`,
		`INSERT INTO pqr.ct_log (name, url, created_by) VALUES ('l', 'https://log.example/x', 't')`,
		`INSERT INTO pqr.ct_found (host, supplier_id, log_id, entry_index, entry_time) SELECT 'new.bank.example', '` + s1 + `', id, 7, now() FROM pqr.ct_log`} {
		if _, err := su.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	api := fakeAPI{issuances: map[string][]ctsearch.Issuance{"bank.example": {{DNSNames: []string{"old.bank.example"}}}}}
	s := &Source{DB: app, API: api}
	names := func() string {
		r, err := s.Domain(context.Background(), "bank.example")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, is := range r.Issuances {
			out = append(out, is.DNSNames...)
		}
		return strings.Join(out, " ")
	}
	set := func(v string) {
		if _, err := su.Exec(`UPDATE flag SET value = $1 WHERE name = 'ct_source'`, v); err != nil {
			t.Fatal(err)
		}
	}
	if got := names(); got != "old.bank.example" {
		t.Errorf("api: %s", got)
	}
	set(`"both"`)
	if got := names(); got != "old.bank.example new.bank.example" {
		t.Errorf("both: %s", got)
	}
	set(`"ingest"`)
	if got := names(); got != "new.bank.example" {
		t.Errorf("ingest: %s", got)
	}
	set(`"nonsense"`)
	if got := names(); got != "old.bank.example" {
		t.Errorf("an unknown value: %s", got)
	}
}
