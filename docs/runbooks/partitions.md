# Runbook: observation partitions and retention

Stage 7 plan, "Partitions and retention"; D-1, X-07. `pqr.observation` is
partitioned by day (UTC). Each day has its own partition, made seven days
ahead with row security forced. `observation_archive` holds everything
before the conversion. Raw observations are kept 90 days. Each day's counts
by target, probe and region (`observation_daily`) are kept after that.

The database plans (`pqr.observation_plan`) and `admin partitions run`
carries the plan out:

1. create the partitions up to seven days ahead;
2. roll up the last three days again, and any day not yet rolled up;
3. detach (`CONCURRENTLY`) and drop each partition past 90 days whose
   every day has a rollup;
4. hold any partition that does not.

It runs daily at 04:23 UTC (US) and 04:29 UTC (EU) from the admin task.
`admin partitions plan` shows what the next run would do and changes
nothing.

## The conversion (migration 0020, once)

Run it in a maintenance window. Attaching the old table takes a lock on it,
and the workers write observations all the time.

1. Announce the window a week ahead. Monitoring pauses for its length: no
   probe results are lost, because they wait in the results queue.
2. Scale the worker service to zero in both stacks. Leave the web service
   up.
3. Deploy. The migrate container runs 0020 (and the expand-only
   migrations with it): it renames the table, drops its foreign keys,
   attaches it as `observation_archive`, restarts the identity after the
   highest ID, and makes eight days of partitions.
4. Check, as the admin task:
   `admin partitions plan` (no "create" for seven days), and
   `SELECT count(*) FROM pqr.observation` equal to the count before.
5. Scale the workers back. The results queue drains within the hour.

## Alarm: observation-days-ahead

Fewer than three days of partitions ahead: two daily runs have failed. When
none is left, any write for the next day fails, because there is no
default partition.

1. The task's log (`/pqr/admin`, stream `admin/admin/...` around 04:23).
2. Run it by hand: `scripts/run-task.sh admin partitions run`. It reports
   what it created, rolled up, detached and held.
3. If it fails creating a partition, `admin partitions plan` names it; the
   usual cause is a lock held by a long query. Find it in
   `pg_stat_activity` and wait for it or end it.

## Alarm: observation-day-held

A partition past 90 days is kept because one of its days has no rollup. It
is kept on purpose: dropping it would lose that day for good.

1. `admin partitions plan` lists it as `hold-no-rollup` with the day.
2. Roll the day up: the next run rolls up any day not yet rolled up. If it
   fails, the run's log says why (usually a statement timeout on a large
   day: run it again by hand).
3. The partition is detached and dropped on the next run after its rollup
   exists.

## Changing the retention

`admin partitions run -keep N` keeps N days (at least 30). The task's
command in `infra/app/stage7.tf` and `infra/eu/stage7.tf` carries the
default; change it there, not by hand, so the next run does not undo it.
Restore drills (`docs/runbooks/restore-drill.md`) restore whatever
partitions exist on the day.
