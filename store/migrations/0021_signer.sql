-- Stage 7, the second signer (plan, "The second signer"; Q-1, X-08).
-- Expand-only.
--
-- The evidence analyst trains as second signer from 3 July to 29 September:
-- they grade as usual, a larger share of their grades is re-graded blind by
-- the first signer (V3's run 'double'), and the qualification rule
-- (grading.Decide) is applied to those pairs. They sign alone only once a
-- passing decision is recorded here; until then the database refuses any
-- signing act of theirs. Once qualified, they sign others' grades but never
-- their own: their own grade that moves a band still waits for another
-- signer.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

CREATE TABLE signer_qualification (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  trainee     text NOT NULL CHECK (trainee ~ '^[^@[:space:]]+@[^@[:space:]]+$' AND trainee = lower(trainee)),
  signer      text NOT NULL CHECK (signer ~ '^[^@[:space:]]+@[^@[:space:]]+$' AND signer = lower(signer)),
  opened_on   date NOT NULL,
  closes_on   date NOT NULL,
  rate        numeric NOT NULL DEFAULT 0.30 CHECK (rate >= 0.10 AND rate <= 1), -- the share the first signer re-grades
  state       text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'qualified', 'not_qualified', 'withdrawn')),
  opened_by   text NOT NULL,
  progress    jsonb,       -- the rule on the pairs so far (weekly)
  checked_at  timestamptz,
  decision    jsonb,       -- the rule on the pairs at the decision
  decided_at  timestamptz,
  decided_by  text,
  withdrawn_at timestamptz,
  withdrawn_reason text CHECK (length(withdrawn_reason) <= 300),
  CHECK (trainee <> signer),
  CHECK (closes_on >= opened_on + 42),                        -- six weeks at least
  CHECK ((state = 'open') = (decided_at IS NULL)),
  CHECK ((decided_at IS NULL) = (decided_by IS NULL)),
  CHECK (state = 'open' OR decision IS NOT NULL OR (state = 'withdrawn' AND withdrawn_at IS NOT NULL)),
  CHECK (state <> 'qualified' OR (decision->>'qualified')::boolean),
  CHECK ((state = 'withdrawn') = (withdrawn_at IS NOT NULL))
);
CREATE UNIQUE INDEX signer_qualification_open ON signer_qualification (trainee) WHERE state = 'open';
CREATE UNIQUE INDEX signer_qualification_qualified ON signer_qualification (trainee) WHERE state = 'qualified';
ALTER TABLE signer_qualification ENABLE ROW LEVEL SECURITY;
ALTER TABLE signer_qualification FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON signer_qualification FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY sq_service ON signer_qualification FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY sq_grader ON signer_qualification FOR SELECT TO pqr_grader USING (true);
GRANT SELECT, INSERT, UPDATE ON signer_qualification TO pqr_app;
GRANT SELECT ON signer_qualification TO pqr_grader;

-- A decision stands: who trained whom, and when, never change; the closing
-- date only moves later while open (an extension); a decided row only moves
-- from qualified to withdrawn.
CREATE FUNCTION signer_qualification_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF NEW.trainee <> OLD.trainee OR NEW.signer <> OLD.signer OR NEW.opened_on <> OLD.opened_on OR NEW.opened_by <> OLD.opened_by THEN
    RAISE EXCEPTION 'a qualification''s trainee, signer and opening do not change';
  END IF;
  IF NEW.closes_on <> OLD.closes_on AND (OLD.state <> 'open' OR NEW.closes_on < OLD.closes_on) THEN
    RAISE EXCEPTION 'a qualification is only extended, and only while open';
  END IF;
  IF OLD.state <> 'open' AND NOT (OLD.state = 'qualified' AND NEW.state = 'withdrawn'
       AND NEW.decision = OLD.decision AND NEW.decided_at = OLD.decided_at AND NEW.decided_by = OLD.decided_by) THEN
    RAISE EXCEPTION 'a decided qualification stands, or a qualified signer is withdrawn';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER signer_qualification_guard BEFORE UPDATE ON signer_qualification FOR EACH ROW EXECUTE FUNCTION signer_qualification_guard();

-- A grader's standing: 'qualified' (a second signer), 'open' (in training,
-- with the share re-graded), 'trainee' (trained, not qualified or
-- withdrawn: signs nothing), or no row (never a trainee: the first signer
-- and outside graders).
CREATE FUNCTION signer_standing(p_email text) RETURNS TABLE (state text, rate numeric, signer text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT CASE WHEN bool_or(q.state = 'qualified') THEN 'qualified' WHEN bool_or(q.state = 'open') THEN 'open' ELSE 'trainee' END,
         coalesce(max(q.rate) FILTER (WHERE q.state = 'open'), 0.10),
         coalesce(max(q.signer) FILTER (WHERE q.state = 'qualified'), max(q.signer) FILTER (WHERE q.state = 'open'), max(q.signer))
    FROM signer_qualification q
   WHERE q.trainee = lower(p_email)
  HAVING count(*) > 0 $$;
REVOKE ALL ON FUNCTION signer_standing(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION signer_standing(text) TO pqr_grader, pqr_app;

-- Whether anyone is qualified as second signer: then the first signer's own
-- grades are sampled too, for a second signer to re-grade blind (the weekly
-- report covers both directions).
CREATE FUNCTION signer_second_qualified() RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT EXISTS (SELECT 1 FROM signer_qualification WHERE state = 'qualified') $$;
REVOKE ALL ON FUNCTION signer_second_qualified() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION signer_second_qualified() TO pqr_grader, pqr_app;

-- Signing is the database's to refuse, not only the application's. A
-- signing act on a grade: confirming a band change, approving a held grade,
-- marking a sampled grade reviewed, or confirming or declining a verifier's
-- or an assessor's grade. A trainee who is not qualified signs nothing; a
-- second signer never signs their own grade (an item they held, a grade of
-- theirs whose band change they would confirm, or a sampled grade they
-- confirmed themselves).
CREATE FUNCTION grade_queue_signer() RETURNS trigger LANGUAGE plpgsql SET search_path = pqr, pg_catalog AS $$
DECLARE
  who text;
  st text;
  signs boolean;
BEGIN
  IF cur_actor() NOT LIKE 'signer:%' THEN
    RETURN NEW;
  END IF;
  who := lower(substr(cur_actor(), 8));
  SELECT s.state INTO st FROM signer_standing(who) s;
  IF st IS NULL THEN
    RETURN NEW;
  END IF;
  signs := (NEW.band_change_confirmed AND NOT coalesce(OLD.band_change_confirmed, false))
        OR NEW.approved_by IS DISTINCT FROM OLD.approved_by
        OR NEW.reviewed_by IS DISTINCT FROM OLD.reviewed_by
        OR (OLD.source <> 'signer' AND NEW.state IS DISTINCT FROM OLD.state);
  IF NOT signs THEN
    RETURN NEW;
  END IF;
  IF st <> 'qualified' THEN
    RAISE EXCEPTION 'only a qualified signer signs grades' USING ERRCODE = '42501';
  END IF;
  IF lower(OLD.held_by) = who
     OR (OLD.source = 'signer' AND lower(NEW.graded_by) = who AND NEW.approved_by IS NULL)
     OR (NEW.reviewed_by IS DISTINCT FROM OLD.reviewed_by AND lower(OLD.graded_by) = who) THEN
    RAISE EXCEPTION 'a second signer does not sign their own grades' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER grade_queue_signer BEFORE UPDATE ON grade_queue FOR EACH ROW EXECUTE FUNCTION grade_queue_signer();

-- The qualification's pairs, for the service: each of the trainee's hand
-- grades in the period that the sample put in run 'double', with the first
-- signer's blind re-grade (the earliest, at any time before the decision).
-- The week counts from the opening, by the trainee's grade; an item moved a
-- band when the trainee's grade was held and approved for it.
CREATE FUNCTION qualification_pairs(p_id uuid)
RETURNS TABLE (pair_id uuid, week int, trainee_rubric double precision, trainee_grade int,
               signer_rubric double precision, signer_grade int, band_moving boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT p.id,
         floor(extract(epoch FROM q.graded_at - (s.opened_on::timestamp AT TIME ZONE 'UTC')) / 604800)::int,
         q.rubric::float8, q.grade, g.rubric::float8, g.grade,
         q.approved_by IS NOT NULL
    FROM signer_qualification s
    JOIN grade_queue q ON lower(q.graded_by) = s.trainee AND q.source = 'signer' AND q.state = 'graded'
    JOIN v3_pair p ON p.queue_id = q.id AND p.run = 'double'
    JOIN LATERAL (SELECT * FROM v3_grade x WHERE x.pair_id = p.id AND x.grader = 'signer:' || s.signer
                   ORDER BY x.graded_at LIMIT 1) g ON true
   WHERE is_service() AND s.id = p_id
     AND q.graded_at >= (s.opened_on::timestamp AT TIME ZONE 'UTC')
     AND q.graded_at < ((s.closes_on + 1)::timestamp AT TIME ZONE 'UTC')
     AND (s.decided_at IS NULL OR g.graded_at < s.decided_at)
     AND q.rubric IS NOT NULL AND q.grade IS NOT NULL
   ORDER BY q.graded_at, p.id $$;
REVOKE ALL ON FUNCTION qualification_pairs(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qualification_pairs(uuid) TO pqr_app;

-- The weekly double-grading review, by direction: who graded first and who
-- second (the analyst and the first signer; once a second signer is
-- qualified, the first signer's grades re-graded by the second as well).
ALTER TABLE grading_week ADD COLUMN directions jsonb NOT NULL DEFAULT '[]';

RESET ROLE;
RESET search_path;
