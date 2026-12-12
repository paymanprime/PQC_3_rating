package app

// Stage 7's rows in the seeded world, each with markers for who may see it.
func seedStage7(w *world, x func(string, ...any), id func(string) string, see func(string, ...string)) {
	// Fourth-party edges on each buyer's declared host: only that buyer's
	// views may show them. Xmail's discovered host is excluded by both.
	x(`INSERT INTO pqr.fp_edge (subject, kind, category, provider, signal, evidence, confidence, observed_at) VALUES
		('a-only.xmail.example', 'host', 'cdn', 'alpha-fp-provider', 'cname-suffix', 'alpha-fp-evidence.example', 0.95, now()),
		('b-only.xmail.example', 'host', 'cdn', 'beta-fp-provider', 'cname-suffix', 'beta-fp-evidence.example', 0.95, now()),
		('api.acmepay.example', 'host', 'ca', 'acme-fp-ca', 'issuer-org', 'ACME-FP-ISSUER', 1, now())`)
	see("alpha-fp-provider", gA)
	see("alpha-fp-evidence.example", gA)
	see("beta-fp-provider", gB)
	see("beta-fp-evidence.example", gB)
	see("ACME-FP-ISSUER", gA)
}
