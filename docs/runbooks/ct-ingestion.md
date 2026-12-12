# Runbook: reading CT logs directly

Stage 7 plan, "Reading CT logs directly"; C-1, X-06. The worker follows
Static CT API logs every minute (job `ct_ingest`). It reads names tiles
where a log serves them and data tiles where not, full tiles only. It
matches every name against the monitored suppliers' registered domains.
Until the decision it runs in shadow beside the certificate-search API.
The global flag `ct_source` says what discovery uses: `api`, `both` or
`ingest`. The free check keeps the API whatever the flag says.

A name ingestion finds is only a name to look at. It still resolves,
passes the deny list and is attributed before any probe connects.

## Logs

- `admin ct logs`: each log's position, tree size, last read and last
  error.
- `admin ct log add -name NAME -url https://... -by WHO [-names auto|yes|no]`
  follows a log, from the tile boundary before its current checkpoint.
  `-names auto` tries names tiles and falls back to data tiles on a 404.
- `admin ct log off -name NAME -by WHO` stops following it. Do this when a
  log is retired from the CT log list.

## Alarms

- **ct-log-errors** (ops): a log failed on every run for 30 minutes.
  `admin ct logs` shows the error. A log that is down or read-only for
  good is turned off; a parse error is a bug (keep the tile and add it to
  the `ctmatch` tests).
- **ct-backlog** (information): more than two million entries behind for
  three hours. Usually a log's growth spurt; it catches up. If it does
  not, the worker is short of time: check `CTEntriesRead` against the
  logs' growth.
- **ct-bandwidth** (information): more than 333 GB read in a day, the
  10 TB a month budget. Check for a log re-read from the start, or a
  names-tiles log that fell back to data tiles.
- **ct-missing** (information): the daily comparison found names the API
  found and ingestion did not. Look at each in `pqr.ct_compare`: a log we
  do not follow (add it), a certificate newer than the 36 hours allowed
  (it settles), or a matching bug.

## The decision (after 60 days of shadow)

`admin ct decision [-as-of DATE]` exits 0 only when ingestion has run for
60 days and, over the last 30, found everything the API found. Then set
`ct_source` to `"ingest"` (`admin flag set ct_source '"ingest"' -by A
-reason "CT decision"`) and reduce or cancel the API subscription. If it
exits 1, the API stays. Record the missing names and why in the decision
record, fix what can be fixed, and decide again after 30 more days.
