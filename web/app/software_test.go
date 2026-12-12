package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestSoftwareScreens: a supplier declares and removes its own channels,
// seen by every buyer that monitors it; a buyer's analyst declares one
// privately; a viewer cannot; a channel that cannot be read is refused at
// declaration; nobody removes another's channel; a read with a DSA key
// shows as such.
func TestSoftwareScreens(t *testing.T) {
	w := newWorld(t)
	sa, sb := w.as(w.person("uSA")), w.as(w.person("uSB"))
	analyst, viewer, beta := w.as(w.person("uAa")), w.as(w.person("uAv")), w.as(w.person("uBo"))
	page := sa.get("/portal/software").body
	if !strings.Contains(page, "ACMEPAY-CHANNEL") || !strings.Contains(page, "openpgp-v4: dsa") || strings.Contains(page, "ALPHA-CHANNEL") {
		t.Fatalf("Acmepay's page:\n%s", page)
	}
	must(t, sa.post("/portal/software", url.Values{"kind": {"oci"}, "ref": {"ghcr.io/acmepay/agent:2"}}), http.StatusSeeOther)
	must(t, sa.post("/portal/software", url.Values{"kind": {"openpgp"}, "ref": {"http://apt.acmepay.example/InRelease"}}), http.StatusBadRequest, "cannot be read")
	must(t, sa.post("/portal/software", url.Values{"kind": {"oci"}, "ref": {"ghcr.io/acmepay/agent:2"}}), http.StatusBadRequest, "already declared")
	must(t, sb.post("/portal/software/"+w.ids["swSA"]+"/remove", nil), http.StatusNotFound)
	// Alpha's analyst sees Acmepay's channels and declares one privately.
	must(t, analyst.get("/app/suppliers/"+w.sup[gSA]+"/software"), http.StatusOK, "ghcr.io/acmepay/agent:2")
	must(t, analyst.post("/app/suppliers/"+w.sup[gSA]+"/software", url.Values{"kind": {"sigstore"}, "ref": {"https://acmepay.example/rel.sigstore.json"}}), http.StatusSeeOther)
	must(t, viewer.post("/app/suppliers/"+w.sup[gSA]+"/software", url.Values{"kind": {"sigstore"}, "ref": {"https://acmepay.example/x.json"}}), http.StatusForbidden)
	must(t, analyst.post("/app/suppliers/"+w.sup[gSB]+"/software", url.Values{"kind": {"sigstore"}, "ref": {"https://ledgerline.example/x.json"}}), http.StatusNotFound)
	if strings.Contains(sa.get("/portal/software").body, "rel.sigstore.json") {
		t.Error("the supplier sees a buyer's private channel")
	}
	if strings.Contains(beta.get("/app/suppliers/"+w.sup[gSX]+"/software").body, "ALPHA-CHANNEL") {
		t.Error("Beta sees Alpha's private channel")
	}
	must(t, analyst.post("/app/software/"+w.ids["swSA"]+"/remove", nil), http.StatusNotFound)
	must(t, beta.post("/app/software/"+w.ids["swA"]+"/remove", nil), http.StatusNotFound)
	must(t, analyst.post("/app/software/"+w.ids["swA"]+"/remove", nil), http.StatusSeeOther)
	var removed bool
	_ = w.su.QueryRow(`SELECT removed_at IS NOT NULL FROM pqr.sw_channel WHERE id = $1`, w.ids["swA"]).Scan(&removed)
	if !removed {
		t.Error("Alpha's channel was not removed")
	}
	must(t, sa.post("/portal/software/"+w.ids["swSA"]+"/remove", nil), http.StatusSeeOther)
}
