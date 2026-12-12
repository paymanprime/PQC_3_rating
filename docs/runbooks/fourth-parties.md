# Runbook: the fourth-party graph

Stage 7 plan, "The fourth-party graph"; F-1, F-2, X-01, X-02. The probe
hosts collect DNS facts (probe `FP`): each monitored host daily, each
supplier's zone weekly. The worker classifies them hourly at :20 into edges
(`pqr.fp_edge`): provider, category, signal, evidence and confidence. Rules
are `fourthparty/rules.json`. The provider address lists are the reference
data `provider_ranges`. Buyers with the flag `fourth_parties` see their own
portfolio's views at `/app/fourth-parties`.

Everything here is inferred from public observation. An edge is not a
contract, and the pages and the register export say so.

## Questions from buyers

- **"This provider is wrong."** Open the supplier's page
  (`/app/fourth-parties/suppliers/ID`): each edge shows its signal and
  evidence. If the evidence is stale, the next daily collection corrects
  it. If a rule is wrong, fix it in `fourthparty/rules.json` by pull
  request. The new rules hash reclassifies every subject within a day, and
  suppliers whose CDN changed are re-scored.
- **"Edges below 0.5."** They are shown and never act: no edge mark, no
  share in a view, nothing in a what-if.
- **Conflicts** (two providers for one role) are kept, flagged and
  down-weighted. They usually mean a migration in progress, or a CDN in
  front of a cloud.

## Alarm: fourth-parties-stopped

The classifier has not run for three hours.

1. The worker's log: "fourth parties classified" each hour, or an error.
2. `provider ranges` missing: the classifier needs a good copy of the
   reference data (`refdata-stale-provider_ranges`,
   `docs/runbooks/refdata-failure.md`).
3. A large reclassification after a rules change takes several runs. That
   is expected, and each run still reports.

## Provider ranges

The daily reference job fetches AWS, Google Cloud, Cloudflare and Fastly
lists. Each snapshot records what each provider added and removed. A list
that lost more than half its prefixes is refused, and the last good copy
stays in force (`docs/runbooks/refdata-failure.md`). If the provider
really did shrink its list (check its announcement), the tolerance in
`refdata/providers.go` changes by reviewed pull request; then
`refdata run -source provider_ranges`.

## Read replica

The concentration views and what-if runs read across a tenant's whole
portfolio. Move them to a replica when, for a week:

- their 95th-percentile latency passes 2 seconds. The web service logs
  each portfolio-wide view; in CloudWatch Logs Insights on `/pqr/web`:
  `filter msg = "portfolio view" | stats pct(ms, 95) by view, bin(1d)`; or
- the primary's CPU passes 60% at the daily peak. The information alarm
  `database-cpu-over-60-replica-check` fires on such days.

To move: set `stage7.read_replica` to true in `infra/config.json` and apply.
The web service gets `PQR_DB_REPLICA_HOST` on its next deploy. The views
then show the replica's lag. A what-if never runs on stale data without
saying so.

Alarm `read-replica-lag-over-5-minutes`: the views say how far behind they
are. If the lag stays, check the replica's CPU and storage. To go back,
set `read_replica` to false: the views read the primary again on the next
deploy. Turn off the replica's deletion protection by hand before applying
its removal.
