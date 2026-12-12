# Runbook: the month-24 measures

Stage 7 plan, "Month-24 measures and the funding decision"; G-1, X-12.
Engineering reports its measures exactly, from the database, with
definitions fixed in advance (`internal/tools/measures`). It does not
recommend which way the company should go.

| Measure | Definition | Base case |
|---|---|---|
| Monitored suppliers | Distinct suppliers with at least one endpoint observed in the last 26 hours | about 8,900 |
| Customers; ARR | Paying tenants; annualised contract value, from the billing export | 56; $1.07M |
| Reuse rate | Share of evidence requests (campaigns) sent in the month that the supplier answered by releasing, in the month, answers submitted before the request | 35% |
| Graded reviews | Grades signed by a person in the month: hand grades, and verified or assessed grades a signer confirmed | about 137 |
| Platforms licensed | Platforms with a billing account, not disabled at the month's end, with a metered request in the month | - |
| Fresh coverage | Share of live endpoints observed in the last 26 hours | 99.5% |

"The last 26 hours" means the 26 hours before the month's end. It needs
raw observations, which are kept 90 days, so the series is the values
recorded at each month's end, not a recomputation.

## Monthly

1. **The 1st, 00:07 UTC (US) and 00:13 UTC (EU):** the scheduled task runs
   `admin measures record -by scheduler`. It records the month just ended,
   each value with its query's hash. Customers and ARR are missing: they
   are not in the database.
2. **When the billing export is ready** (Stripe: customers with their
   tenant ID, status at the month's end, and annual value in USD, as
   `customer,tenant_id,status,annual_value_usd`):
   `admin measures record -month YYYY-MM -billing export.csv -by WHO`.
   It adds customers and ARR and keeps the rest as recorded. If a query
   no longer gives a recorded value, it says so and keeps the recorded
   one.

## Reproducing a month (X-12)

Within 90 days of the month's end, a second person runs
`admin measures -month YYYY-MM -queries -billing export.csv` and compares
the values with `admin measures series`. The queries are printed in full.
The hashes match the recorded ones unless the code changed, and the values
match unless the data under them changed (an endpoint removed with an
earlier date, say). Explain any difference in writing.

## The pack (13 November)

- `admin measures series` in each stack gives each measure's monthly
  series.
- Counts add across the two stacks, except monitored suppliers: a supplier
  may be on lists in both regions. Count the union:
  `admin measures domains -month 2028-10` in each stack, then
  `sort -u us.txt eu.txt | wc -l`.
- Add the gap to the base case and the cost per monitored supplier (the
  month's bill divided by monitored suppliers).
