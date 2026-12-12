package app

import (
	"net/http"
	"strings"
	"testing"
)

// TestFourthPartyScreens: a buyer's views show the providers behind its own
// suppliers' endpoints, never another buyer's declared ones; the what-if
// answers for a CDN and refuses a malformed question; the register export
// is a draft that says so; a tenant without the feature gets a plain refusal.
func TestFourthPartyScreens(t *testing.T) {
	w := newWorld(t)
	viewer, beta := w.as(w.person("uAv")), w.as(w.person("uBo"))
	page := viewer.get("/app/fourth-parties")
	if page.code != http.StatusOK || !strings.Contains(page.body, "alpha-fp-provider") || strings.Contains(page.body, "beta-fp-provider") ||
		!strings.Contains(page.body, "not from contracts") {
		t.Fatalf("Alpha's views: %d\n%s", page.code, page.body)
	}
	must(t, viewer.get("/app/fourth-parties/suppliers/"+w.sup[gSX]), http.StatusOK, "alpha-fp-evidence.example")
	if strings.Contains(beta.get("/app/fourth-parties/suppliers/"+w.sup[gSX]).body, "alpha-fp") {
		t.Error("Beta sees Alpha's declared host's edges")
	}
	must(t, viewer.get("/app/fourth-parties/suppliers/"+w.sup[gSB]), http.StatusNotFound)
	must(t, viewer.get("/app/fourth-parties/whatif?provider=alpha-fp-provider&change=off"), http.StatusOK, "1 of your suppliers are behind it. 0 re-scored")
	must(t, viewer.get("/app/fourth-parties/whatif?provider=beta-fp-provider&change=off"), http.StatusOK, "0 of your suppliers")
	must(t, viewer.get("/app/fourth-parties/whatif?provider=alpha-fp-provider&change=sideways"), http.StatusBadRequest)
	csv := viewer.get("/app/fourth-parties/register.csv")
	if csv.code != http.StatusOK || !strings.HasPrefix(csv.body, "# Draft for the register") || !strings.Contains(csv.body, "alpha-fp-provider") ||
		strings.Contains(csv.body, "beta-fp") {
		t.Fatalf("register: %d\n%s", csv.code, csv.body)
	}
	if _, err := w.su.Exec(`UPDATE pqr.tenant_flag SET enabled = false WHERE tenant_id = $1 AND flag = 'fourth_parties'`, w.tenant[gB]); err != nil {
		t.Fatal(err)
	}
	must(t, beta.get("/app/fourth-parties"), http.StatusNotFound, "not switched on")
}
