package specbase

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/web/api"
	"github.com/paymanprime/rating_pqc/web/data"
)

// TestFor: both served specifications name this stack, not the
// documentation domain, and keep everything else.
func TestFor(t *testing.T) {
	for name, spec := range map[string][]byte{"api": api.Spec, "data": data.Spec} {
		out := For(spec, "https://app.ratings.example.net/")
		if strings.Contains(string(out), `"https://pqr.example"`) {
			t.Errorf("%s: still names pqr.example", name)
		}
		var a, b map[string]any
		if json.Unmarshal(spec, &a) != nil || json.Unmarshal(out, &b) != nil {
			t.Fatalf("%s: not JSON", name)
		}
		if s := b["servers"].([]any)[0].(map[string]any)["url"]; s != "https://app.ratings.example.net" {
			t.Errorf("%s: servers %v", name, s)
		}
		if len(a["paths"].(map[string]any)) != len(b["paths"].(map[string]any)) || a["openapi"] != b["openapi"] {
			t.Errorf("%s: paths or version changed", name)
		}
	}
	for _, base := range []string{"", "http://localhost:8080", "not a url", "https://user@x.example"} {
		if string(For(api.Spec, base)) != string(api.Spec) {
			t.Errorf("%q: changed the spec", base)
		}
	}
}
