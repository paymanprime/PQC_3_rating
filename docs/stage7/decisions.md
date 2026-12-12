# Stage 7 decisions

Where the build differs from the Stage 7 plan
(`pqc_rating_stage7_fourth_parties_scale.tex`) or its starter kit, or
settles something they left open, and why. The earlier stages' decisions
still hold.

The request asked for a "rotation autopilot"; the plans describe the PQC
readiness rating, and this stage builds the rating's Stage 7 as planned.

## The fourth-party graph (F-1, F-2)

- **The probe hosts collect, the worker classifies.** The application never
  resolves supplier names itself. A host target (`target.protocol = 'fp'`)
  gets one DNS collection a day from a rotating region, and each supplier's
  zone its name servers and mail exchangers weekly on a hashed day
  (`monitor.PlanTarget`, `PlanFPZone`). The probe host follows the CNAME
  chain one hop at a time through the project's own DNS client
  (`discovery/dnsq`): in the lab, a resolver's canonical name was the first
  hop of a two-hop chain and hid the CDN at the end.
- **Rules are data, embedded and hashed.** 79 rules in
  `fourthparty/rules.json` and the CDNs' origin-leg facts in
  `providers.json`. A suffix matches on whole labels only, so
  `cloudfront.net.evil.example` and `notcloudfront.net` never match; `*`
  stands for one label. `ValidateRules` runs in CI.
- **Edges below 0.5 confidence are kept and shown, but never act.** They do
  not mark an endpoint as an edge, count in a concentration view or enter a
  what-if (`fourthparty.MinConfidence`). Conflicting signals for one subject
  are all kept, each edge flagged as conflicting, and down-weighted.
- **Classification is hourly and versioned.** The version is the rules'
  hash and the provider ranges' SHA-256. A new version reclassifies every
  subject, in batches that catch up at 71,400 endpoints within a day. A
  host whose CDN changes queues a re-score of its suppliers.
- **Provider ranges are reference data.** The `provider_ranges` job
  (`refdata`) fetches AWS, Google Cloud, Cloudflare (v4 and v6) and Fastly
  daily. It records what each provider added and removed. It refuses a list
  that lost more than half its prefixes, and the last good copy stays in
  force. It is alarmed like the other reference data.
- **The CDN mark in ratings is read as of the rating's time.** The snapshot
  takes a CDN edge only if its confidence is 0.5 or more and it was
  observed at or before the as-of time, so an old rating recomputes bit for
  bit after the graph changes.
- **Views read a replica when there is one**, and show its lag. The
  register export (`/app/fourth-parties/register.csv`) is labelled a draft
  for DORA's register of information: inferred dependencies are not
  contracts.
- **Who sees what.** A buyer sees the edges of the hosts it sees: its own
  declared endpoints and the suppliers' discovered ones, never another
  buyer's declared endpoints, and none it has excluded. A supplier's
  contact sees its own. Classifications (`fp_subject`) are the service's.

## Software signatures (S-1)

- **Six kinds of channel**: OpenPGP repositories (`openpgp`), published
  OpenPGP keys (`openpgp-keys`), X.509 signing certificates (`x509`),
  Sigstore bundles (`sigstore`), container images, where the reader takes
  cosign tags and Notary Project signatures (`oci`), and Go checksum keys
  (`gosumdb`). The kit's parsers are used as they were; the channel layer
  (`swsig.ParseChannel`, `Read`) is new.
- **The probe hosts read channels, weekly**, on a hashed day from a
  rotating region (about 1,100 reads a day at 7,600 channels), as they
  read everything else from suppliers. Reads are HTTPS only. A registry
  gets an anonymous bearer token. Redirects are followed only to HTTPS, at
  most three. Files are capped at 4 MB.
- **Checksum-database keys of every signed-note type.** Go 1.27's key list
  carries an ML-DSA-44 key (C2SP signed-note type 0x06, timestamped
  checkpoint cosignatures) beside sum.golang.org's Ed25519 key; CI found it.
  The reader knows types 0x01, 0x02, 0x04, 0x05 and 0x06. A
  checksum-database channel may be 2,048 characters long, where URLs and
  images stay at 500 (`swsig.MaxRef`, migrations 0018 and 0022), so an
  ML-DSA-44 key can be declared and earns its post-quantum credit under
  1.3.
- **A channel that could not be read is unread, never unsigned.** It is
  shown as such and contributes nothing to a rating.
- **Three sources.** A supplier declares channels in its portal, and every
  buyer that monitors it sees them. A buyer may declare one privately, for
  itself, for a supplier on its list. Discovery may record one as the
  service. Only removal changes a channel; the database refuses any other
  update.

## Method 1.3 (M-1)

- **Numbered 1.3.0, as planned.** Version 1.2 is reserved for Stage 6's
  contingent changes. If none has shipped by code complete on 30 June, the
  release takes the number 1.2.0 with the same content, before any rating
  uses it (`score.Method13`).
- **Software-signing assets**: weight 0.6, less if discovered. A channel
  counts only when its weakest key is disallowed (a penalty) or
  post-quantum (a credit); keys in between are reported and left out. A
  channel not read in 21 days drops out. Under 1.1, a snapshot with the new
  kind scores as if it were absent, with a finding saying so (X-03).
- **CDN edges marked automatically** from the graph, as above.
- **The dates are global flags**, as for 1.1: `method13_notice` and
  `method13_from`. 1.3 is previewed beside 1.1 during the notice and wins
  once in force. The notice names what would change each supplier's
  rating back (CDN edges, weak signing keys).

## Direct CT ingestion (C-1)

- **Names tiles where a log serves them, data tiles where not**, falling
  back on a 404. Full tiles only: each is read at the width its path
  declares. Partial tiles are left until they fill. Leases keep two workers
  off one log.
- **Tiles are not checked against the signed tree head.** A log that
  served false entries could only make us look at a name under a domain we
  already monitor. Every name still resolves, passes the deny list and is
  attributed before a probe connects.
- **Shadow first.** The flag `ct_source` is `api` (the certificate-search
  API alone), `both` (union) or `ingest`. The daily comparison samples 100
  domains, waits 36 hours for certificates to settle, and records what the
  API found that ingestion did not. `admin ct decision` passes after 60
  days of shadow only if ingestion found everything the API found in the
  last 30 days. The free check keeps the API whatever the flag says.

## Partitions and retention (D-1)

- **Migration 0020 converts the table in place.** The old
  `pqr.observation` becomes the partition `observation_archive`, holding
  everything before the day after the migration. Each later day has its
  own partition, made seven days ahead, with row security forced. There is
  no default partition: a row for a day without one fails, and the alarm
  on days ahead says why before that happens.
- **Observations lose their foreign keys.** Dropping a partition with keys
  to `target` and `mon_job` locked those tables against writers; the test
  saw a deadlock. A job's identifier is never reused, so a `job_id` whose
  job is gone matches nothing.
- **Rollups before drops.** `observation_daily` keeps each day's counts by
  target, probe and region, with a marker per day. `observation_plan`
  rolls up the last three days again and any day not yet rolled up. It
  detaches only partitions past 90 days whose every day has a rollup;
  anything else is held, and alarmed.
- **The maintenance is an admin command** (`admin partitions run`), daily
  from the admin task in both stacks. `DETACH PARTITION ... CONCURRENTLY`
  cannot run inside a function or a transaction. Under four writers and two
  readers the test saw no errors.
- **The migration needs a maintenance window**: workers at zero while it
  attaches the old table (`docs/runbooks/partitions.md`).

## The second signer (Q-1)

- **The rule is the kit's**, on the grading package's kappa
  (`grading.Decide`). It reproduces the plan's table: 0.897 and 0.924 for
  the steady trainee; 33 grades up and 7 down, p = 4e-5, for the lenient
  one. The bootstrap is seeded from the qualification's ID, so anyone
  re-running the decision on the same pairs gets the same bounds
  (`admin signer pairs` exports them).
- **The pairs are the double-grading run's.** During training, 30% of the
  trainee's grades are sampled, instead of 10%, for the first signer to
  re-grade blind. The keyed hash is monotone in the rate, so the 10%
  sample is inside it. A pair counts if the trainee graded in the period
  and the named first signer re-graded it before the decision. An item
  "moved a band" if the trainee's grade was held and approved for it.
- **The database enforces the standing, not only the application.** A
  trigger on `grade_queue` refuses any signing act by a trainee who is not
  qualified: confirming a band change, approving a held grade, marking a
  sample reviewed, or deciding a verified or assessed grade. A recorded
  decision stands; only a withdrawal changes a qualified signer.
- **Separation of duties.** The plan says the second signer does not sign
  grades of evidence they prepared or converted. Here nobody on staff
  prepares or converts evidence (the sandbox converts, suppliers prepare),
  so the rule applies to the second signer's own work. Their own grade
  that moves a band is held for another signer. They never approve their
  own held grade, and never review a sampled grade they confirmed. They do
  sign others' grades: another analyst's held grades, and verifiers' and
  assessors' proposals.
- **Both directions.** Once anyone is qualified, the first signer's own
  hand grades are sampled at 10% for the second signer to re-grade blind.
  The weekly review records agreement for each direction
  (`grading_week.directions`).
- **The analyst stays on `PQR_STAFF_ANALYSTS`.** Qualification, not
  configuration, makes them a second signer. A trainee in the database is
  refused signing acts even if someone lists them as a first signer.

## Scale and operations (G-1, R-1)

- **The probe fleet doubles to four hosts a region** (configuration
  `stage7.probe_hosts_per_region`). The plan says endpoints are assigned by
  hash so that losing a worker moves only its share. The hosts of a region
  already take groups from one queue, which gives that property without
  per-host assignment: a lost host's in-flight groups return to the queue
  after the visibility timeout, and the others take them. Probes stay at
  twelve connections an endpoint a day. Four of each region's six reserved
  addresses are now in use.
- **Freshness by region** covers TLS endpoints only. Every region probes
  every TLS endpoint daily (P1a). SSH and mail rotate one region a day, so
  a per-region share of those would be under 100% by design; the overall
  share still covers them.
- **The read replica is optional**, as the plan says ("if needed"). It is
  off until the trigger: for a week, the views' 95th-percentile latency
  passes 2 seconds, or the primary's CPU passes 60% at the daily peak. An
  information alarm counts the CPU days. Database storage may now grow to
  200 GB for 90 days of raw observations.
- **The month-24 measures are recorded, not recomputed.** The coverage
  measures need raw observations, which are kept 90 days. The series in
  the pack is therefore the values recorded at each month's end by the
  scheduled `admin measures record`, each with its query's hash; a
  recorded value stands. Customers and ARR come from the billing export,
  not the database, and are added by hand. Each stack records its own
  measures. `admin measures domains` lists the monitored suppliers' domains
  so the two stacks can be counted together without double counting.
- **The 2028 Type II window** uses the existing coverage checker, with the
  2028 populations tested in CI (`TestTypeII2028`).
- **Toolchain**: CI stays on Go 1.27.5. The plan's move to Go 1.31 by
  2 October, after its release candidate has run in CI, is a manual step.
  The build still uses only the standard library and `lib/pq`.
