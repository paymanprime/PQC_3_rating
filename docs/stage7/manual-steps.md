# Stage 7: what people must do

In order, against the plan's dates (Saturday 1 April to Thursday 30
November 2028). The steps for Stages 0 to 6 come first. Admin commands run
as one-off tasks: `scripts/run-task.sh admin ...` in the US stack and
`scripts/run-task.sh admin-eu ...` in the EU stack. "Apply" means the deploy
workflow's apply (staging, staging EU, sandbox, sandbox EU, app, EU, probe).

## April: the maintenance window and the fourth-party graph

1. **Maintenance window for migration 0020** (observations partitioned by
   day). Announce it a week ahead. Scale both stacks' workers to zero,
   deploy, and watch the migrate container finish; it attaches the old
   table as `observation_archive`. Then scale the workers back
   (`docs/runbooks/partitions.md`, "The conversion"). Migrations 0017 to
   0019 and 0021 to 0023 are expand-only and run with it.
2. **Apply** the Stage 7 infrastructure: the daily partition and monthly
   measures tasks, the alarms, storage up to 200 GB, and in the probe stack
   two more hosts a region. Check the scanner page lists twelve addresses
   and every new host's prober is running.
3. **Check partitions** the next morning: `admin partitions plan` shows
   nothing to create for seven days, and the `observation-days-ahead`
   alarm is quiet.
4. **Provider ranges.** The first daily reference run fetches
   `provider_ranges`. Check `refdata-stale-provider_ranges` is quiet and
   the worker's log shows "fourth parties classified" each hour.
5. **The fourth-party lab in CI** stays green (`lab/fourthparty/setup.sh`,
   `PQR_REQUIRE_FPLAB=true`).
6. **A demo tenant for the account executive**, in staging:
   `admin tenant create`, then `admin tenant flag` for `monitoring`,
   `ratings`, `fourth_parties` and `software`, and a list imported from
   well-known public suppliers. Once the graph has a day of edges, its
   views, what-if and register export are the demonstration. The account
   executive also gets the method paper 1.3 (August) and the security
   questionnaire library drawn from the SOC 2 reports.

## April to September: fourth parties (X-01, X-02)

7. **Design partners first.** For each partner that agreed:
   `admin tenant flag -tenant ID -flag fourth_parties -on -by WHO -reason
   "fourth-party beta"`.
8. **X-01 hand check.** Take 200 endpoints of design partners at random
   from `/app/fourth-parties/register.csv`, and check each edge against
   the public evidence (the chain, the addresses, the certificate's issuer,
   the identity provider). At least 95% of edges at confidence 0.9 or
   more must be confirmed. Correct rules in `fourthparty/rules.json`
   through a pull request; the new rules hash reclassifies everything
   within a day.
9. **July: system description.** Add the fourth-party data source and the
   provider lists to the SOC 2 system description.
10. **September: general availability.** Turn `fourth_parties` on for
   every tenant whose contract includes it.

## May to September: software signatures (X-05)

11. **Suppliers declare channels** in their portals (`/portal/software`).
    Turn `software` on for buyers that want to declare channels for their
    suppliers.
12. **X-05 hand check.** Read 50 declared channels of design partners by
    hand: the repository's keys, the image's signatures. Every channel must
    be read, or the reason it could not be must be explained on its page.

## June to September: method 1.3 (X-03, X-04)

13. **30 June: code complete; freeze the snapshot.** If none of Stage 6's
    contingent method changes has shipped, renumber 1.3.0 as 1.2.0 before
    any rating uses it (`score.Method13`).
14. **July: the back-test** on the 30 June snapshot:
    `admin backtest -as-of 2028-06-30 -method 1.3 -b 5000 -out
    s3:results-shadow/admin/backtest-13.md -notices
    s3:results-shadow/admin/notices-13.json`. It must exit 0
    (`docs/runbooks/method-notice.md`).
15. **1 August: notice.** Set `method13_notice` to
    `"2028-08-01T00:00:00Z"` and `method13_from` to
    `"2028-09-01T00:00:00Z"`, publish the method paper 1.3, then
    `admin method13 notify -in s3:results-shadow/admin/notices-13.json -by A`.
16. **1 September: in force.** Check that the first ratings after midnight
    carry 1.3.0, and that `admin ratings recompute -since 24h` exits 0.

## April to October: CT ingestion (X-06)

17. **Add the logs** to follow, from the current CT log list (usable Static
    CT API logs): `admin ct log add -name NAME -url https://... -by WHO`.
    Set `ct_source` to `"both"`.
18. **Shadow for 60 days.** Watch `ct-missing` and the comparison
    (`docs/runbooks/ct-ingestion.md`).
19. **The decision**, after 60 days: `admin ct decision`. If it exits 0,
    set `ct_source` to `"ingest"` and reduce or cancel the
    certificate-search subscription. Otherwise the API stays, and the
    missing names are explained in the decision record.

## July to September: the second signer (X-08)

20. **Monday 3 July: open the qualification.**
    `admin signer open -trainee analyst@... -signer c@... -from 2028-07-03
    -until 2028-09-29 -by c`. From then on, 30% of the analyst's grades are
    sampled for C's blind re-grade. C needs about 67 hours over the
    period.
21. **Weekly**, the Monday review's e-mail and `admin signer status` show
    progress.
22. **By 29 September: decide.** `admin signer decide -by c ID`. If the
    rule has not passed, extend the period
    (`admin signer extend -until DATE ID`), revise the rubric notes, and
    keep the first signer's sole authority meanwhile
    (`docs/runbooks/second-signer.md`).
23. **October:** the second signer signs alone, and the first signer
    re-grades 10% of their work blind.

## Scale, people and operations

24. **July: the read-replica check.** If, for a week, the fourth-party
    views' 95th-percentile latency passes 2 seconds, or the
    `database-cpu-over-60-replica-check` alarm fired on most days, set
    `stage7.read_replica` to true and apply
    (`docs/runbooks/fourth-parties.md`, "Read replica").
25. **Monday 3 July: the second engineer.** Add them to `people` in
    `infra/config.json` under the key `e2` and apply the organisation
    stack: ReadOnly in every account and Operator in the app and probe
    accounts (`infra/org/identity.tf`); Admin stays with P and C. They
    join the on-call rotation from August.
26. **Go 1.31.** Add its release candidate to CI when it appears (expected
    August). Move production by Monday 2 October: the `go-version` in
    every workflow and `go.mod`'s `go` and `toolchain` lines.
27. **Restore drills 5 and 6**, 15 June and 15 September, both regions
    (X-09, `docs/runbooks/restore-drill.md`).
28. **SOC 2.** Run the coverage checker weekly on the 2028 window (X-10):
    `admin controls period -from 2028-01-01 -to 2028-12-31 -instances
    FILE -events FILE -holidays FILE`. Fix each finding within its cycle.
29. **May: bug bounty scope** widens to the fourth-party views, the
    what-if and the software pages.
30. **November: freshness at about 9,000 suppliers** (X-11): the month's
    minimum of `ObservedWithin26hPercent` and of each region's
    `RegionObservedWithin26hPercent`, with `SuppliersMonitored`.

## The month-24 measures (X-12)

31. **On the 1st of each month** the scheduled task records the month just
    ended. Add customers and ARR from the billing export:
    `admin measures record -month YYYY-MM -billing FILE -by WHO`
    (`docs/runbooks/measures.md`).
32. **By 13 November: the pack.** `admin measures series` in both stacks.
    Count the monitored suppliers across both stacks as the union of
    `admin measures domains -month 2028-10` from each. A second person
    reproduces October from the printed queries
    (`admin measures -month 2028-10 -queries`) and gets the same numbers.
