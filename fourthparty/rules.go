package fourthparty

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// The rules and provider facts are data (Stage 7 plan, "Signals and rules"):
// C reviews them each quarter, and a change ships as a change to these files.
var (
	//go:embed rules.json
	rulesJSON []byte
	//go:embed providers.json
	providersJSON []byte
)

var signals = map[string]bool{"cname-suffix": true, "ns-suffix": true, "mx-suffix": true, "issuer-org": true, "oidc-host-suffix": true}

// Categories in display order.
var Categories = []Category{CDN, Cloud, DNS, Email, CA, IdP}

// CategoryName is a category as a buyer reads it.
func CategoryName(c Category) string {
	return map[Category]string{CDN: "CDN", Cloud: "Cloud hosting", DNS: "DNS", Email: "Mail", CA: "Certificate authority", IdP: "Identity provider"}[c]
}

func validCategory(c Category) bool {
	for _, x := range Categories {
		if x == c {
			return true
		}
	}
	return false
}

// ValidateRules checks a rule set: known signals and categories, a match,
// a confidence in (0, 1], and no two rules with the same signal and match.
func ValidateRules(rs []Rule) error {
	seen := map[string]bool{}
	for i, r := range rs {
		if !signals[r.Signal] {
			return fmt.Errorf("rule %d: signal %q", i, r.Signal)
		}
		if !validCategory(r.Category) {
			return fmt.Errorf("rule %d: category %q", i, r.Category)
		}
		if strings.TrimSpace(r.Match) == "" || r.Provider == "" {
			return fmt.Errorf("rule %d: no match or provider", i)
		}
		if !(r.Confidence > 0 && r.Confidence <= 1) {
			return fmt.Errorf("rule %d: confidence %v", i, r.Confidence)
		}
		if r.Signal != "issuer-org" && strings.Contains(strings.TrimSuffix(r.Match, "*"), "*") && !strings.Contains(r.Match, "*.") {
			return fmt.Errorf("rule %d: a wildcard ends a label: %q", i, r.Match)
		}
		k := r.Signal + " " + strings.ToLower(r.Match)
		if seen[k] {
			return fmt.Errorf("rule %d: %s listed twice", i, k)
		}
		seen[k] = true
	}
	return nil
}

// DefaultRules is the rule set this build carries.
func DefaultRules() ([]Rule, error) {
	var rs []Rule
	if err := json.Unmarshal(rulesJSON, &rs); err != nil {
		return nil, err
	}
	return rs, ValidateRules(rs)
}

// RulesHash names a rule set, so edges classified under another are redone.
func RulesHash(rs []Rule) string {
	b, _ := json.Marshal(rs)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// ProviderFact is what we know of a provider, with its source and the date
// it was checked: for a CDN, whether it offers hybrid key exchange on the
// origin leg ("preferred", "setting" or "unknown").
type ProviderFact struct {
	Provider  string   `json:"provider"`
	Name      string   `json:"name"`
	Category  Category `json:"category"`
	OriginLeg string   `json:"origin_leg,omitempty"`
	Note      string   `json:"note"`
	Source    string   `json:"source,omitempty"`
	Checked   string   `json:"checked"`
}

// Providers is the provider facts this build carries, by provider.
func Providers() (map[string]ProviderFact, error) {
	var fs []ProviderFact
	if err := json.Unmarshal(providersJSON, &fs); err != nil {
		return nil, err
	}
	out := map[string]ProviderFact{}
	for _, f := range fs {
		if f.Provider == "" || !validCategory(f.Category) || f.Checked == "" {
			return nil, fmt.Errorf("provider fact %+v is incomplete", f)
		}
		if f.Category == CDN && f.OriginLeg != "preferred" && f.OriginLeg != "setting" && f.OriginLeg != "unknown" {
			return nil, fmt.Errorf("provider %s: origin_leg %q", f.Provider, f.OriginLeg)
		}
		out[f.Provider] = f
	}
	return out, nil
}
