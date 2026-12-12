package ratings

import (
	"context"
	"database/sql"
	"encoding/base64"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/swsig"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// TestSoftwareAssets (Stage 7): the supplier's declared apt repository,
// signed with DSA, and Alpha's private image channel, signed with LMS, reach
// each buyer's snapshot as it sees them; a stale read and an unread channel
// add nothing; method 1.1 scores the snapshot as if they were absent, and
// method 1.3 lowers the score for DSA and raises it for LMS.
func TestSoftwareAssets(t *testing.T) {
	su, _, d, _ := setup(t)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	type ch struct {
		tenant, kind, ref string
		res               *swsig.Result
		outcome           string
		age               string
	}
	for _, c := range []ch{
		{"", swsig.KindOpenPGP, "https://apt.payroll-co.com/dists/stable/InRelease",
			&swsig.Result{Kind: swsig.KindOpenPGP, Sigs: []swsig.Sig{{Format: "openpgp-v4", Key: score.Key{Alg: "dsa"}, Confidence: 1}}}, "ok", "2 days"},
		{tA, swsig.KindOCI, "ghcr.io/payroll-co/agent:2",
			&swsig.Result{Kind: swsig.KindOCI, Sigs: []swsig.Sig{{Format: "sigstore-bundle", Key: score.Key{Alg: "lms"}, Confidence: 1}}}, "ok", "1 day"},
		{"", swsig.KindX509, "https://payroll-co.com/old.pem",
			&swsig.Result{Kind: swsig.KindX509, Sigs: []swsig.Sig{{Format: "x509", Key: score.Key{Alg: "rsa", Bits: 1024}, Confidence: 1}}}, "ok", "40 days"},
		{"", swsig.KindSigstore, "https://payroll-co.com/rel.sigstore.json", nil, "protocol_error", "1 day"},
		// A checksum-database key of ML-DSA-44 (signed-note type 0x06): about
		// 1,760 characters, through the channel and the target.
		{tB, swsig.KindGoSumDB, "sum.payroll-co.com+01234567+" + base64.StdEncoding.EncodeToString(append([]byte{0x06}, make([]byte, 1312)...)),
			&swsig.Result{Kind: swsig.KindGoSumDB, Sigs: []swsig.Sig{{Format: "go-note", Key: score.Key{Alg: "ml-dsa", Param: "ML-DSA-44"}, Confidence: 1}}}, "ok", "1 day"},
	} {
		tg, err := swsig.ParseChannel(c.kind, c.ref)
		if err != nil {
			t.Fatal(err)
		}
		src := "supplier"
		if c.tenant != "" {
			src = "buyer"
		}
		x(`INSERT INTO pqr.sw_channel (supplier_id, tenant_id, kind, ref, host, path, source) VALUES ($1, NULLIF($2, '')::uuid, $3, $4, $5, $6, $7)`,
			sup, c.tenant, c.kind, c.ref, tg.Host, tg.Path, src)
		x(`INSERT INTO pqr.target (host, port, protocol, path, entity) VALUES ($1, 443, 'swsig', $2, $3)`, tg.Host, tg.Path, tg.Kind)
		o := monitor.Obs{Summary: "x"}
		if c.res != nil {
			o.Facts = map[string]any{"sw": c.res}
		}
		x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, detail)
			SELECT id, 'us-east-1', 'SW', now() - $4::interval, $5, $6 FROM pqr.target WHERE host = $1 AND path = $2 AND entity = $3`,
			tg.Host, tg.Path, tg.Kind, c.age, c.outcome, obsJSON(t, o))
	}
	now := d.now().Truncate(time.Microsecond)
	build := func(tenant string) *Input {
		var in *Input
		if err := tenancy.Tx(context.Background(), d.DB, tenancy.ForTenant(tenant), func(tx *sql.Tx) error {
			var err error
			in, err = Build(context.Background(), tx, d.bank(), tenant, sup, now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return in
	}
	sw := func(in *Input) map[string]score.Asset {
		out := map[string]score.Asset{}
		for _, a := range in.Snapshot.Assets {
			if a.Kind == score.AssetSoftwareSigning {
				out[a.ID] = a
			}
		}
		return out
	}
	a, b := build(tA), build(tB)
	apt, img := SoftwareAssetID("openpgp", "apt.payroll-co.com", "/dists/stable/InRelease"), SoftwareAssetID("oci", "ghcr.io", "/payroll-co/agent:2")
	if got := sw(a); len(got) != 2 || got[apt].Keys[0].Alg != "dsa" || got[img].Keys[0].Alg != "lms" || !got[apt].Declared || got[apt].Omega != OmegaSoftware {
		t.Fatalf("Alpha's software assets: %+v", got)
	}
	if got := sw(b); len(got) != 2 || got[apt].ID != apt {
		t.Fatalf("Beta's software assets (it must not see Alpha's image; it sees its own key): %+v", got)
	}
	for id, x := range sw(b) {
		if id != apt && (len(x.Keys) != 1 || x.Keys[0].Param != "ML-DSA-44") {
			t.Errorf("Beta's checksum-database key: %+v", x)
		}
	}
	plain := *a
	plain.Snapshot.Assets = nil
	for _, x := range a.Snapshot.Assets {
		if x.Kind != score.AssetSoftwareSigning {
			plain.Snapshot.Assets = append(plain.Snapshot.Assets, x)
		}
	}
	m11, m13 := score.Method11(), score.Method13()
	m11.B, m13.B = 200, 200
	with11, _ := score.Score(a.Snapshot, a.Profile, m11)
	without11, _ := score.Score(plain.Snapshot, a.Profile, m11)
	if with11.Score != without11.Score || with11.Lo != without11.Lo {
		t.Errorf("method 1.1 read software assets: %v vs %v", with11.Score, without11.Score)
	}
	// Only the DSA channel: lower under 1.3. Only the LMS one: higher.
	only := func(id string) score.Snapshot {
		s := plain.Snapshot
		s.Assets = append(append([]score.Asset(nil), plain.Snapshot.Assets...), sw(a)[id])
		return s
	}
	base13, _ := score.Score(plain.Snapshot, a.Profile, m13)
	dsa, _ := score.Score(only(apt), a.Profile, m13)
	lms, _ := score.Score(only(img), a.Profile, m13)
	if dsa.Score >= base13.Score || lms.Score <= base13.Score {
		t.Errorf("method 1.3: unsigned %.3f, DSA %.3f, LMS %.3f", base13.Score, dsa.Score, lms.Score)
	}
}

// TestMethod13Schedule: 1.1 in force; during 1.3's notice, 1.3 is computed
// beside it; once 1.3 is in force every tenant's ratings use it, and every
// stored rating still recomputes under its own method.
func TestMethod13Schedule(t *testing.T) {
	su, _, d, _ := setup(t)
	now := time.Now()
	d.Dates = &Schedule{Notice: now.Add(-60 * 24 * time.Hour), From: now.Add(-40 * 24 * time.Hour)}
	previews := func() int {
		var n int
		if err := su.QueryRow(`SELECT count(*) FROM pqr.rating_preview WHERE tenant_id = $1 AND method = '1.3.0'`, tA).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	d.Dates13 = &Schedule{Notice: now.Add(24 * time.Hour), From: now.Add(31 * 24 * time.Hour)}
	if r := rate(t, d, tA); r.Rating.Method != "1.1.0" || previews() != 0 {
		t.Fatalf("before 1.3's notice: %s, %d previews", r.Rating.Method, previews())
	}
	d.Dates13 = &Schedule{Notice: now.Add(-24 * time.Hour), From: now.Add(29 * 24 * time.Hour)}
	if r := rate(t, d, tA); r.Rating.Method != "1.1.0" || previews() != 1 {
		t.Fatalf("during 1.3's notice: %s, %d previews", r.Rating.Method, previews())
	}
	d.Dates13 = &Schedule{Notice: now.Add(-31 * 24 * time.Hour), From: now.Add(-time.Hour)}
	if r := rate(t, d, tA); r.Rating.Method != "1.3.0" {
		t.Fatalf("1.3 in force: %s", r.Rating.Method)
	}
	rs, err := su.Query(`SELECT id::text FROM pqr.rating WHERE tenant_id = $1`, tA)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	for rs.Next() {
		var id string
		_ = rs.Scan(&id)
		if stored, again, err := Recompute(context.Background(), su, id); err != nil || stored != again {
			t.Errorf("rating %s: %v; %s vs %s", id, err, stored, again)
		}
	}
	// The global flags drive it in production.
	if _, err := su.Exec(`UPDATE flag SET value = '"2028-08-01T04:00:00Z"' WHERE name = 'method13_notice';
		UPDATE flag SET value = '"2028-09-01T04:00:00Z"' WHERE name = 'method13_from'`); err != nil {
		t.Fatal(err)
	}
	s, err := ReadScheduleOf(context.Background(), su, "method13")
	if err != nil || !s.InForce(time.Date(2028, 9, 1, 4, 0, 0, 0, time.UTC)) || !s.Previewing(time.Date(2028, 8, 15, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v %v", s, err)
	}
}
