# Stage 7 acceptance tests

All twelve must pass by the exit on Thursday 30 November 2028 (Stage 7
plan, "Exit and acceptance tests"). Someone other than the builder runs each
test that is not automatic. They keep its output as evidence in the release
record and, for X-07, X-09 and X-10, in the compliance platform.

"In CI" means the check runs on every pull request (`go.yml`), on Go 1.27.5,
with the race detector, PostgreSQL 16, the earlier stages' tools and the
fourth-party BIND lab (`lab/fourthparty/setup.sh`). "Staging" and
"Production" need the environment; the commands are in `manual-steps.md`.

| ID | Requirement | Test | Passes when | How, and status |
|---|---|---|---|---|
| X-01 | F-1 | Classifier and collector tests; 200 hand-checked endpoints of design partners | All as tabled; at least 95% of edges at 0.9 or more confirmed | In CI: `fourthparty` `TestClassify` (the plan's cases: look-alike names never match; conflicting signals kept, flagged and down-weighted; a CDN in front of a cloud), `TestRanges`, `TestDefaultRules` (every category has a rule; the provider facts load), `TestCompareRanges`, `TestDNSLab` (real chains through BIND, one hop at a time, including the two-CDN chain); `fourthparty/graph` `TestGraph` (edges, conflicts, reclassification on a new version, re-scoring when a host's CDN changes); `monitor` `TestSummarizeFourthParty`, `TestPlanDay`; `probe/prober` `TestMonitorFP`; `discovery/dnsq` `TestNames`; `refdata` `TestProviderRanges` (a list that lost half its prefixes refused). Production: the 200 endpoints (manual steps, "X-01") |
| X-02 | F-2 | Concentration shares sum to one per category; the what-if never raises a score when a provider turns hybrid off | Both hold | In CI: `fourthparty` `TestPortfolio` (300 suppliers: shares sum to one in every category; no supplier improves when its CDN turns hybrid off); `fourthparty/graph` `TestGraph` (views, register export and what-if from a buyer's own portfolio, never with another buyer's declared endpoints); `web/app` `TestFourthPartyScreens`; tenancy suite (`fp_edge`, `fp_subject`) |
| X-03 | M-1 | Method 0.9 to 1.1 golden tests; 1.1 on snapshots with the new asset kind | Bit for bit | In CI: `score` `TestMethod10AgainstV7`, `TestWorkedExample`, `TestWorkedExample11`, `TestBitsAcrossMachines`, `TestMethod11IgnoresSoftwareSigning` (1.1 gives the same bits with and without software-signing assets), `TestMethod13SoftwareSigning`, `TestMethod13AutoEdges`; `fourthparty` `TestPortfolio` (1.1 ignores the CDN mark); `validation` `TestBacktest13` (row "1.1 with and without the new kind": tau 1, no change) |
| X-04 | M-1 | Method 1.3 back-test on the 30 June snapshot; incentive test; letters list | No current-algorithm channel lowers a score; letters equal the affected set | In CI: `validation` `TestBacktest13` (synthetic portfolio: no current-algorithm channel lowered under 1.3, all post-quantum ones raise, the weak ones lower; the notice list is exactly the suppliers whose band changes or whose score moves by more than a point, each with a cause); `ratings` `TestMethod13Schedule`, `TestDescribeRemedies`, `TestMethodNotices`. Production: `admin backtest -as-of 2028-06-30 -method 1.3 ...` exits 0 (`docs/runbooks/method-notice.md`) |
| X-05 | S-1 | OpenPGP, X.509 and registry tests; 50 declared channels of design partners checked by hand | All as tabled; every channel read or explained | In CI: `swsig` `TestGnuPG`, `TestUbuntuArchive`, `TestRFC9980`, `TestGoChecksumDB`, `TestSPKI`, `TestRegistry`, `TestParseChannel`, `TestRead` (a fake registry with a token and a redirect), `FuzzParseSignatures`, `FuzzParseChannel`; `probe/prober` `TestMonitorSW`; `ratings` `TestSoftwareAssets`; `web/app` `TestSoftwareScreens`; tenancy suite (`sw_channel`). Production: the 50 channels (manual steps, "X-05") |
| X-06 | C-1 | CT tile tests; 60 days of shadow comparison | Ingestion finds everything the API found in the last 30 days, or the API stays | In CI: `ctmatch` `TestTilePath`, `TestParseCheckpoint`, `TestTileRoundTrip`, `TestThroughput`, `FuzzParseDataTile`, `FuzzParseCheckpoint`; `ctingest` `TestIngest` (data tiles and names tiles, full tiles only, look-alikes refused, the comparison, the decision waiting for 60 days), `TestSource`. Production: `admin ct decision` after 60 days (`docs/runbooks/ct-ingestion.md`) |
| X-07 | D-1 | Partition tests; 30 days of production maintenance | No write errors; no day detached before its rollup | In CI: `partitions` `TestConversion` (rows survive the conversion; identifiers continue), `TestMaintenance` (100 days on, four writers and two readers: no errors; 11 partitions detached, none before its rollup; a held day; a week's query plans seven partitions; a row for a day with no partition fails); `monitor` `TestFreshness` (days ahead and held); tenancy and drill suites (partitions forced and read through their parent). Production: 30 days of the daily task with `observation-days-ahead` and `observation-day-held` quiet |
| X-08 | Q-1 | Qualification rule on the July to September pairs | Rule passes, or the period is extended | In CI: `grading` `TestDecide` (the plan's four simulated trainees), `TestPairsNeeded`, `TestQualification` (pairs from the database; the trigger refuses a trainee's signing acts and a second signer's own; directions; withdrawal); `web/app` `TestSecondSigner`; tenancy suite (`signer_qualification`). Production: `admin signer decide` (`docs/runbooks/second-signer.md`) |
| X-09 | R-1 | Restore drills 5 and 6, both regions | Checksums equal; within 8 hours | The Stage 5 drill (`internal/tools/drill`, rehearsed in CI), now over the partitioned table. Production: 15 June and 15 September (`docs/runbooks/restore-drill.md`) |
| X-10 | R-1 | Coverage checker on the 2028 window, weekly | No findings, or each fixed within its cycle | In CI: `compliance/controls` `TestTypeII2028` (populations 366, 52, 4, 2 and 1; a clean year has no findings), `TestTypeIIFindsHoles`. Weekly: `admin controls period -from 2028-01-01 -to 2028-12-31 ...` on the compliance platform's export |
| X-11 | G-1 | Freshness at about 9,000 suppliers, November | 99.5% of endpoints within 26 hours | In CI: `monitor` `TestFreshness` (overall and by region; a region whose probes stopped shows at 0). Production: `ObservedWithin26hPercent` at or above 99.5, and each region's `RegionObservedWithin26hPercent`, with `SuppliersMonitored` about 9,000 |
| X-12 | G-1 | Month-24 measures reproduced from their queries by a second person | Same numbers | In CI: `measures` `TestMeasures` (each measure on a small world; a second run gives the same numbers; a recorded month stands). Production: the second person runs `admin measures -month 2028-10 -queries` within 90 days and compares with `admin measures series` (`docs/runbooks/measures.md`) |

Further checks, also in CI:

- The route matrix (`web/app` `TestRouteMatrix`) covers the fourth-party
  and software screens for every principal and seeded identifier.
- `internal/tools/tenants` `TestMoveCoversEveryTable` and `TestMove`
  cover `sw_channel` (a buyer's private channels move with the tenant; a
  supplier's own are shared), and a moved supplier's CT findings are purged.
- The tenancy suite's reads and writes cover the 11 new tables, and every
  day partition is forced and read through its parent.
- The fuzz lists (`go.yml` 20 seconds, `nightly.yml` ten minutes) include
  `swsig` `FuzzParseSignatures` and `FuzzParseChannel`, and `ctmatch`
  `FuzzParseDataTile` and `FuzzParseCheckpoint`.
- `infra`: `tofu fmt`, the HCL check and checkov pass over the Stage 7
  files.
