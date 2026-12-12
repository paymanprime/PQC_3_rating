// Package specbase serves an OpenAPI document with this stack's own base
// URL. The embedded specifications name the documentation domain, and a
// client generated from them must call the stack that served them.
package specbase

import (
	"encoding/json"
	"net/url"
	"strings"
)

// For returns spec with its servers set to base and info.contact.url to
// base's origin. It returns spec unchanged when base is not an absolute
// https URL (tests and local runs).
func For(spec []byte, base string) []byte {
	u, err := url.Parse(strings.TrimSuffix(base, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return spec
	}
	var doc map[string]any
	if json.Unmarshal(spec, &doc) != nil {
		return spec
	}
	origin := "https://" + u.Host
	doc["servers"] = []any{map[string]any{"url": origin + u.Path}}
	if info, ok := doc["info"].(map[string]any); ok {
		if c, ok := info["contact"].(map[string]any); ok {
			c["url"] = origin
		}
	}
	out, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return spec
	}
	return out
}
