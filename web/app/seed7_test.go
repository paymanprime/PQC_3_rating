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
	// Software channels: Acmepay's own (read, DSA), and Alpha's private one
	// for Xmail.
	x(`INSERT INTO pqr.sw_channel (id, supplier_id, tenant_id, kind, ref, host, path, source, created_by) VALUES
		($1, $3, NULL, 'openpgp', 'https://apt.acmepay.example/ACMEPAY-CHANNEL', 'apt.acmepay.example', '/ACMEPAY-CHANNEL', 'supplier', $5),
		($2, $4, $6, 'x509', 'https://xmail.example/ALPHA-CHANNEL.pem', 'xmail.example', '/ALPHA-CHANNEL.pem', 'buyer', $7)`,
		id("swSA"), id("swA"), w.sup[gSA], w.sup[gSX], w.ids["uSA"], w.tenant[gA], w.ids["uAo"])
	x(`INSERT INTO pqr.target (host, port, protocol, path, entity) VALUES ('apt.acmepay.example', 443, 'swsig', '/ACMEPAY-CHANNEL', 'openpgp')`)
	x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, detail) SELECT id, 'us-east-1', 'SW', now() - interval '1 day', 'ok',
		'{"summary":"software channel signed with dsa","facts":{"sw":{"kind":"openpgp","sigs":[{"format":"openpgp-v4","key":{"alg":"dsa"},"confidence":1}]}}}'
		FROM pqr.target WHERE protocol = 'swsig'`)
	see("ACMEPAY-CHANNEL", gA, gSA)
	see(w.ids["swSA"], gSA)
	see("ALPHA-CHANNEL", gA)
	see(w.ids["swA"], gA)
}
