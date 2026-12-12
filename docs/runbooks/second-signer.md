# Runbook: qualifying the second signer

Stage 7 plan, "The second signer"; Q-1, X-08. The evidence analyst trains
from Monday 3 July to Friday 29 September. They grade as usual. 30% of
their grades are sampled, instead of 10%, and the first signer (C)
re-grades them blind in V3's view (run `double`), about 200 items. The
trainee signs alone only once the rule has passed and the decision is
recorded. Until then the database refuses any signing act of theirs, even
if the application let one through.

## The rule (`grading.Decide`)

All must hold on the pairs of the period:

- at least 150 pairs over at least six weeks;
- the bootstrap 95% lower bound of linearly weighted kappa at least 0.80,
  on rubric levels and on grades separately;
- no week with ten or more pairs below 0.70;
- at least 85% exact agreement on items that moved a band (the trainee's
  grade was held and approved);
- no lean: a sign test on the grade disagreements with p above 0.01.

## Commands

| Command | What |
|---|---|
| `admin signer open -trainee EMAIL -signer EMAIL -from 2028-07-03 -until 2028-09-29 -by WHO [-rate 0.30]` | Opens the period (at least six weeks); the sample rate rises at once |
| `admin signer status` | Every qualification, its state and the latest progress |
| `admin signer check ID` | The rule on the pairs so far, in words |
| `admin signer pairs ID > pairs.csv` | The pairs, for a second person to re-run the rule (the seed is printed) |
| `admin signer decide -by WHO ID` | Records "qualified" if the rule passes; otherwise refuses while the period is open |
| `admin signer decide -close -by WHO ID` | After the closing date: records "not qualified" |
| `admin signer extend -until DATE ID` | Moves the closing date later, while open |
| `admin signer withdraw -trainee EMAIL -reason TEXT` | Ends a second signer's standing; they qualify again only through a new period |

## Weekly

The Monday review (`docs/runbooks/double-grading.md`) re-checks each open
qualification and records its progress. It mails the signer when the rule
passes ("record the decision") or when the period has closed without
passing. `SignerQualificationPairs` counts the pairs.

## If the rule has not passed by 29 September

1. `admin signer check ID` says which conditions failed.
2. A lean (the sign test) or a week below the floor: go through the
   disagreements with the trainee, and revise the rubric notes they read
   differently.
3. Too few pairs: extend (`admin signer extend -until 2028-10-27 ID`).
   About 60 pairs suffice for a trainee one category off 4% of the time,
   and about 200 at 8%.
4. Meanwhile the first signer keeps sole authority. The trainee's
   band-moving grades still wait for them.

## After qualification

- The second signer reaches the signer's pages from their next request.
  They approve other analysts' held grades, confirm or decline verifiers'
  and assessors' proposals, and grade blind in V3's view.
- **They never sign their own work.** Their own grade that moves a band is
  held for another signer. They cannot approve their own held grade, or
  mark reviewed a sampled grade they confirmed. The database refuses
  these too.
- **Both directions.** The first signer re-grades 10% of the second's hand
  grades blind, and the second re-grades 10% of the first's. The Monday
  review reports each direction (`grading_week.directions`).
- If agreement in either direction falls below 0.80 for three weeks
  running, consider `admin signer withdraw`, and open a new period after
  the rubric notes are revised.
