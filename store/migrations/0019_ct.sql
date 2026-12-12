-- Stage 7, reading certificate-transparency logs directly (plan, "Reading
-- CT logs directly"; C-1, X-06). Expand-only.
--
-- The worker follows the Static CT API logs listed here, reading names tiles
-- where a log serves them and data tiles where it does not, and keeps every
-- new hostname under a monitored supplier's domain. Until the decision on
-- 29 September 2028 this runs in shadow: each day a sample of monitored
-- domains is asked of the certificate-search API as well, and what the API
-- found in the last 30 days that ingestion did not is recorded. Everything
-- here is the service's; nothing is a tenant's.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

CREATE TABLE ct_log (
  id           int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name         text NOT NULL UNIQUE,
  url          text NOT NULL UNIQUE CHECK (url ~ '^https://[a-z0-9.-]+(:[0-9]{1,5})?(/[!-~]*)?$' AND url !~ '/$'),  -- the monitoring prefix
  state        text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'off')),
  names        text NOT NULL DEFAULT 'auto' CHECK (names IN ('auto', 'yes', 'no')),  -- names tiles: try them, use them, or read data tiles
  position     bigint CHECK (position >= 0),          -- the next entry to read; NULL until the first checkpoint
  tree_size    bigint,
  checked_at   timestamptz,
  started_at   timestamptz,                            -- the first checkpoint read: hostnames before it are the API's alone
  leased_until timestamptz,                            -- one worker reads a log at a time
  bytes        bigint NOT NULL DEFAULT 0,              -- downloaded, all time
  last_error   text NOT NULL DEFAULT '',
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);

-- A new hostname under a monitored supplier's domain, the first time an
-- entry carried it.
CREATE TABLE ct_found (
  host        text NOT NULL CHECK (host = lower(host)),
  supplier_id uuid NOT NULL REFERENCES supplier,
  log_id      int NOT NULL REFERENCES ct_log,
  entry_index bigint NOT NULL,
  entry_time  timestamptz NOT NULL,                   -- the entry's timestamp
  found_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host, supplier_id)
);
CREATE INDEX ct_found_supplier ON ct_found (supplier_id, entry_time);

-- The shadow comparison: one monitored domain asked of the API on a day.
CREATE TABLE ct_compare (
  day         date NOT NULL,
  domain      text NOT NULL,
  supplier_id uuid NOT NULL REFERENCES supplier,
  api_names   int NOT NULL,     -- names the API returned with a certificate in the window
  found       int NOT NULL,     -- of those, how many ingestion had
  missing     text[] NOT NULL DEFAULT '{}',
  extra       int NOT NULL,     -- names ingestion found in the window that the API did not return
  since       timestamptz NOT NULL,   -- the window's start: the later of 30 days ago and the start of ingestion
  PRIMARY KEY (day, domain)
);

ALTER TABLE ct_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE ct_log FORCE ROW LEVEL SECURITY;
ALTER TABLE ct_found ENABLE ROW LEVEL SECURITY;
ALTER TABLE ct_found FORCE ROW LEVEL SECURITY;
ALTER TABLE ct_compare ENABLE ROW LEVEL SECURITY;
ALTER TABLE ct_compare FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON ct_log FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON ct_found FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON ct_compare FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY cl_service ON ct_log FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY cf_service ON ct_found FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY cc_service ON ct_compare FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
GRANT SELECT, INSERT, UPDATE ON ct_log TO pqr_app;
GRANT SELECT, INSERT, DELETE ON ct_found, ct_compare TO pqr_app;

-- The monitored suppliers' registered domains, for the matcher.
CREATE FUNCTION ct_domains() RETURNS TABLE (domain text, supplier_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT DISTINCT s.domain, s.id FROM supplier s
   WHERE is_service() AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                                   WHERE ts.supplier_id = s.id) $$;
REVOKE ALL ON FUNCTION ct_domains() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ct_domains() TO pqr_app;

RESET ROLE;
RESET search_path;

-- Where new hostnames come from (C-1): 'api' until the decision; 'both'
-- keeps the API for history and adds ingestion; 'ingest' replaces the API.
INSERT INTO flag (name, value, changed_by) VALUES ('ct_source', '"api"', 'migration 0019') ON CONFLICT (name) DO NOTHING;
