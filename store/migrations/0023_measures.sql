-- Stage 7, the month-24 measures (plan, "Month-24 measures and the funding
-- decision"; X-12). Expand-only.
--
-- Each month's measures, recorded once at the month's end by "admin
-- measures record" from fixed queries (internal/tools/measures), with the
-- hash of the query that produced each; a recorded month stands. A second
-- person reproduces a month by running the same query as of the same time
-- while its raw observations are kept (90 days).
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

CREATE TABLE measure_value (
  month        date NOT NULL CHECK (extract(day FROM month) = 1),
  measure      text NOT NULL CHECK (measure ~ '^[a-z0-9_]{1,40}$'),
  num          numeric,
  den          numeric,
  value        numeric NOT NULL,
  as_of        timestamptz NOT NULL,
  source       text NOT NULL CHECK (length(source) BETWEEN 1 AND 200), -- 'query' or the billing export's name
  query_sha256 text NOT NULL CHECK (query_sha256 ~ '^[0-9a-f]{64}$'),
  computed_at  timestamptz NOT NULL DEFAULT now(),
  computed_by  text NOT NULL CHECK (length(computed_by) BETWEEN 1 AND 100),
  PRIMARY KEY (month, measure)
);
ALTER TABLE measure_value ENABLE ROW LEVEL SECURITY;
ALTER TABLE measure_value FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON measure_value FOR SELECT TO pqr_owner USING (true);
CREATE POLICY owner_ins ON measure_value FOR INSERT TO pqr_owner WITH CHECK (true);
CREATE POLICY mv_service ON measure_value FOR SELECT TO pqr_app USING (is_service());
GRANT SELECT ON measure_value TO pqr_app;

RESET ROLE;
RESET search_path;
