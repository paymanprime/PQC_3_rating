# Stage 7 configuration

What Stage 7 adds to the earlier stages' configuration. `infra/app/stage7.tf`,
`infra/eu/stage7.tf` and `infra/probe/main.tf` set these in production and
staging, from the `stage7` section of `infra/config.json`.

## infra/config.json

| Key | Default | What |
|---|---|---|
| `stage7.probe_hosts_per_region` | 4 | Probe hosts in each region (Stage 6: 2); at most the six reserved addresses |
| `stage7.read_replica` | false | Creates the read replica `pqr-read`, and gives the web service `PQR_DB_REPLICA_HOST` |
| `stage7.replica_class` | `db.t4g.medium` | The replica's instance class |
| `stage7.db_max_storage` | 200 | GB the primary (and the EU primary) may grow to; Stage 6 allowed 50 |

## Environment

| Variable | Task | What |
|---|---|---|
| `PQR_DB_REPLICA_HOST` | web | The read replica's host; the portfolio views read it and show its lag. Unset: they read the primary |
| `PQR_REPLICA_DATABASE_URL` | web | Overrides the replica's connection (local development) |
| `PQR_FPLAB` | tests | The fourth-party BIND lab's address (`127.0.0.1:5311`); `PQR_REQUIRE_FPLAB=true` in CI fails the lab test if it is missing |

The probe hosts, worker and web service need nothing new: the fourth-party
and software-channel probes travel in the existing monitoring messages
(probes `FP` and `SW`).

## Global flags

Set with `admin flag set NAME VALUE -by A -reason WHY`.

| Flag | Default | What |
|---|---|---|
| `method13_notice` | `null` | From then, supplier pages preview method 1.3 beside 1.1 (planned `"2028-08-01T00:00:00Z"`) |
| `method13_from` | `null` | From then, new ratings use 1.3 (planned `"2028-09-01T00:00:00Z"`); must be at least 30 days after the notice |
| `ct_source` | `"api"` | Where discovery reads certificates: `api` (the certificate-search API), `both` (the union, in shadow) or `ingest` (direct ingestion alone, after the decision) |

## Per-tenant flags

| Flag | What it turns on |
|---|---|
| `fourth_parties` | The fourth-party graph: `/app/fourth-parties`, a supplier's providers, the what-if, the register export |
| `software` | Software channels a buyer declares for its suppliers (`/app/suppliers/{id}/software`); suppliers always have `/portal/software` |

## Database

| Object | What |
|---|---|
| `fp_edge`, `fp_subject` | The fourth-party graph's edges and each subject's classification (0017) |
| `sw_channel` | Software channels: supplier, buyer (private) or discovered (0018) |
| `ct_log`, `ct_found`, `ct_compare` | Direct CT ingestion: the logs followed, the names found, the shadow comparison (0019) |
| `observation` (partitioned), `observation_archive_span`, `observation_daily`, `observation_rollup` | Observations by day, and the rollups kept after 90 days (0020) |
| `signer_qualification`, `grading_week.directions` | The second signer's qualification, and double-grading agreement by direction (0021) |
| `freshness_by_region` | Each probe region's share of TLS endpoints observed within 26 hours (0022) |
| `measure_value` | The month-24 measures, recorded once a month (0023) |

## Worker jobs

| Job | When | What |
|---|---|---|
| `fourthparty_classify` | Hourly at :20 | Classifies new DNS, certificate and identity-provider facts into edges; reclassifies on a new rules or ranges version; re-scores suppliers whose CDN changed (`FourthPartySubjectsClassified`, `FourthPartyCDNChanges`) |
| `ct_ingest` | Every minute | Reads new full tiles of each active log (`CTEntriesRead`, `CTBytes`, `CTLagEntries`, `CTHostsFound`, `CTLogErrors`) |
| `ct_compare` | Daily at 05:00 UTC | The shadow comparison with the API (`CTCompareDomains`, `CTCompareMissing`) |
| `grading_week` | Mondays | As in Stage 5, now with agreement by direction, and each open qualification re-checked (`SignerQualificationPairs`) |
| `freshness` | Hourly | As in Stage 6, plus `RegionObservedWithin26hPercent` (dimension `Region`), `ObservationDaysAhead`, `ObservationDaysHeld` |

## Reference data

| Source | What |
|---|---|
| `provider_ranges` | AWS `ip-ranges.json`, Google Cloud `cloud.json`, Cloudflare v4 and v6, Fastly; daily with the others; a list that loses more than half its prefixes is refused |

## Scheduled admin tasks

| Schedule | Stack | Command |
|---|---|---|
| `observation-partitions`, `observation-partitions-eu` | Daily 04:23 and 04:29 UTC | `admin partitions run` |
| `measures`, `measures-eu` | The 1st, 00:07 and 00:13 UTC | `admin measures record -by scheduler` (the month just ended) |

## Alarms

| Alarm | Topic | Runbook |
|---|---|---|
| `observation-days-ahead`, `observation-day-held` (and `eu-`) | ops | `docs/runbooks/partitions.md` |
| `freshness-below-99-5-{use1,usw2,euc1}` (and `eu-`) | ops | `docs/runbooks/availability.md` |
| `fourth-parties-stopped` (and `eu-`) | information | `docs/runbooks/fourth-parties.md` |
| `refdata-stale-provider_ranges` | ops | `docs/runbooks/refdata-failure.md` |
| `ct-bandwidth`, `ct-backlog`, `ct-missing` (and `eu-`) | information | `docs/runbooks/ct-ingestion.md` |
| `ct-log-errors` (and `eu-`) | ops | `docs/runbooks/ct-ingestion.md` |
| `database-cpu-over-60-replica-check` | information | `docs/runbooks/fourth-parties.md` |
| `read-replica-lag-over-5-minutes` (with the replica) | information | `docs/runbooks/fourth-parties.md` |
