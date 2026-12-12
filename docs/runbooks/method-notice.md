# Runbook: announcing a method change (methods 1.1 and 1.3)

Stage 5 plan, "Notice procedure"; M-3, X-04. A method change is announced
30 days before it comes into force, with a back-test. Every buyer gets the
list of its suppliers whose band would change or whose score would move by
more than one point; each such supplier gets its own before-and-after,
through a buyer that has written to it. Earlier ratings keep their method
version and recompute bit for bit.

## Dates (global flags)

| Flag | Value | Effect |
|---|---|---|
| `method11_notice` | `"2027-06-01T00:00:00Z"` | From then, supplier pages show the rating under both methods, labelled (`pqr.rating_preview`) |
| `method11_from` | `"2027-07-01T00:00:00Z"` | From then, new ratings use 1.1 |

Set with `admin flag set NAME VALUE -by A -reason WHY`. The notice must come
before the date in force, or the ratings worker refuses both. To postpone,
move `method11_from` later (and tell buyers); to cancel during the notice,
set both to `null`: the preview disappears and nothing changes.

## Steps

1. **3 May: back-test** on the portfolio frozen on 30 April:
   `admin backtest -as-of 2027-04-30 -b 5000 -out s3:results-shadow/admin/backtest-11.md -notices s3:results-shadow/admin/notices-11.json`.
   It exits 1 unless no zone signed with a current algorithm lowers a score
   (X-03); the report's "Signing a zone never lowers a score" section says
   how many. The comparisons table goes into the method paper.
2. **By 25 May: review the notice list.** Spot-check five suppliers on it
   and five not on it against their ratings under both methods (the
   supplier page's preview, once the notice flag is set on staging).
3. **1 June: set `method11_notice`, then send:**
   `admin method11 notify -in s3:results-shadow/admin/notices-11.json -by A`.
   It queues one notice per buyer (to its owners and analysts) and one
   letter per listed supplier per buyer; job keys name the method, buyer
   and supplier, so running it again sends nothing twice.
4. **Letters not sent** are logged by the worker ("method letter not sent:
   the buyer has not written to the supplier"). That is by design: which
   buyers monitor a supplier is confidential.
5. **Through June: disputes about 1.1** go through the normal dispute
   route (`docs/runbooks/disputes.md`); a finding that is wrong is
   corrected before 1 July.
6. **1 July: 1.1 in force** (the flag set on 1 June does it). Check the
   first ratings computed after midnight carry method 1.1.0, and that
   `admin ratings recompute -since 24h` exits 0.

## Method 1.3 (Stage 7)

Stage 7 plan, "Method 1.3"; M-1, X-03, X-04. The same procedure, with
these dates and commands. 1.3 adds software-signing assets under the
neutral rule and marks endpoints behind a CDN as edges, from the
fourth-party graph. The notice covers both, and each letter says what
would change the supplier's rating back: origin-leg evidence for a CDN
edge, a stronger signing key for a weak one.

| Flag | Value |
|---|---|
| `method13_notice` | `"2028-08-01T00:00:00Z"` |
| `method13_from` | `"2028-09-01T00:00:00Z"` |

1. **30 June: code complete.** If none of Stage 6's contingent changes
   has shipped as 1.2, renumber 1.3.0 as 1.2.0 (`score.Method13`) before
   any rating uses it, and read "1.2" for "1.3" below.
2. **July: back-test** on the 30 June snapshot:
   `admin backtest -as-of 2028-06-30 -method 1.3 -b 5000 -out s3:results-shadow/admin/backtest-13.md -notices s3:results-shadow/admin/notices-13.json`.
   It exits 1 if any channel signed with a current algorithm lowers a
   score. The report gives the plan's comparisons (1.1 with and without
   the new kind, 1.1 to 1.3, every key counted, the NIST profile), the
   incentive test and the edges' effect.
3. **1 August: set both flags, publish the method paper 1.3, then send:**
   `admin method13 notify -in s3:results-shadow/admin/notices-13.json -by A`.
4. **August: disputes about 1.3** go through the normal route. A wrong
   edge is fixed in the rules (`docs/runbooks/fourth-parties.md`); a
   wrongly read key in `swsig`.
5. **1 September: 1.3 in force.** Check that the first ratings after
   midnight carry 1.3.0, and that `admin ratings recompute -since 24h`
   exits 0. For 30 days the portal shows 1.1 and 1.3 side by side.
