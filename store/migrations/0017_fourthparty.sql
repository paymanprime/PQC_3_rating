-- Stage 7, the fourth-party graph (plan, "The fourth-party graph"; F-1,
-- F-2). Expand-only.
--
-- The probe hosts read each monitored host's DNS daily, and each supplier
-- zone's name servers and mail exchangers weekly (probe FP on targets of
-- protocol 'fp'); those observations are public facts and are shared
-- between the stacks with the rest. Each stack classifies them into edges:
-- a host, zone or identity-provider host depends on a provider, with the
-- signal it came from and a confidence. Edges are facts about public names
-- and carry no tenant or supplier; which buyer monitors which supplier, and
-- the concentration views built from that, stay tenant data.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- Stage 7's features, each switched per tenant until general availability
-- (28 September 2028): the fourth-party views, and software signatures.
ALTER TABLE tenant_flag DROP CONSTRAINT tenant_flag_flag;
ALTER TABLE tenant_flag ADD CONSTRAINT tenant_flag_flag CHECK (flag IN ('import', 'campaigns', 'monitoring', 'ratings',
  'evidence', 'handshake', 'exports', 'api', 'sso', 'method10', 'connector', 'profiles', 'dsync', 'audit_export', 'onprem',
  'fourth_parties', 'software'));

ALTER TABLE target DROP CONSTRAINT target_protocol_check;
ALTER TABLE target ADD CONSTRAINT target_protocol_check CHECK (protocol IN ('tls', 'ssh', 'smtp', 'dnssec', 'oidc', 'saml', 'fp'));

-- Targets: as Stage 5, and a DNS target for every monitored endpoint's host
-- and every monitored supplier's zone.
CREATE OR REPLACE FUNCTION monitor_sync() RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE n int; m int;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT e.host, e.port, e.protocol FROM endpoint e
     WHERE e.removed_at IS NULL AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f
             ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
           WHERE ts.supplier_id = e.supplier_id AND (e.tenant_id IS NULL OR e.tenant_id = ts.tenant_id)
             AND NOT EXISTS (SELECT 1 FROM endpoint_exclusion x WHERE x.tenant_id = ts.tenant_id AND x.endpoint_id = e.id))
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS n = ROW_COUNT;
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT s.domain, 0, p.protocol FROM supplier s CROSS JOIN (VALUES ('dnssec'), ('fp')) p(protocol)
     WHERE EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                    WHERE ts.supplier_id = s.id)
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS m = ROW_COUNT;
  n := n + m;
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT e.host, 443, 'oidc' FROM endpoint e
     WHERE e.removed_at IS NULL AND e.protocol = 'tls' AND e.port = 443 AND e.role = 'auth'
       AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                    WHERE ts.supplier_id = e.supplier_id AND (e.tenant_id IS NULL OR e.tenant_id = ts.tenant_id)
                      AND NOT EXISTS (SELECT 1 FROM endpoint_exclusion x WHERE x.tenant_id = ts.tenant_id AND x.endpoint_id = e.id))
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS m = ROW_COUNT;
  n := n + m;
  INSERT INTO target (host, port, protocol, path, entity)
    SELECT DISTINCT substring(i.url FROM '^https://([^/]+)'), 443, i.kind,
           coalesce(NULLIF(rtrim(substring(i.url FROM '^https://[^/]+(/.*)$'), CASE WHEN i.kind = 'oidc' THEN '/' ELSE '' END), ''), ''),
           i.entity
      FROM idp i
     WHERE i.removed_at IS NULL
       AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                    WHERE ts.supplier_id = i.supplier_id AND (i.tenant_id IS NULL OR i.tenant_id = ts.tenant_id))
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS m = ROW_COUNT;
  n := n + m;
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT e.host, 0, 'fp' FROM endpoint e
     WHERE e.removed_at IS NULL AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f
             ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
           WHERE ts.supplier_id = e.supplier_id AND (e.tenant_id IS NULL OR e.tenant_id = ts.tenant_id)
             AND NOT EXISTS (SELECT 1 FROM endpoint_exclusion x WHERE x.tenant_id = ts.tenant_id AND x.endpoint_id = e.id))
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS m = ROW_COUNT;
  RETURN n + m;
END $$;

CREATE OR REPLACE FUNCTION target_suppliers(p_target bigint) RETURNS TABLE (supplier_id uuid, domain text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT DISTINCT s.id, s.domain FROM target t JOIN supplier s ON
      (t.protocol IN ('dnssec', 'fp') AND s.domain = t.host)
   OR (t.protocol = 'fp' AND EXISTS (SELECT 1 FROM endpoint e WHERE e.supplier_id = s.id AND e.removed_at IS NULL AND e.host = t.host))
   OR (t.protocol NOT IN ('dnssec', 'saml', 'fp') AND t.path = '' AND EXISTS (SELECT 1 FROM endpoint e WHERE e.supplier_id = s.id AND e.removed_at IS NULL
         AND e.host = t.host AND (e.port = t.port OR t.protocol = 'oidc')
         AND e.protocol = CASE WHEN t.protocol = 'oidc' THEN 'tls' ELSE t.protocol END))
   OR (t.protocol IN ('oidc', 'saml') AND EXISTS (SELECT 1 FROM idp i WHERE i.supplier_id = s.id AND i.removed_at IS NULL
         AND i.kind = t.protocol AND i.entity = t.entity AND rtrim(i.url, '/') = rtrim(target_url(t), '/')))
   WHERE is_service() AND t.id = p_target $$;

-- A DNS target is seen by whoever sees an endpoint on that host, or the
-- supplier whose zone it is.
CREATE OR REPLACE FUNCTION target_visible(p_host text, p_port int, p_protocol text) RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT CASE p_protocol
    WHEN 'dnssec' THEN EXISTS (SELECT 1 FROM pqr.supplier s WHERE s.domain = p_host)
    WHEN 'oidc' THEN EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.port = 443 AND e.protocol = 'tls' AND e.removed_at IS NULL)
                  OR EXISTS (SELECT 1 FROM pqr.idp i WHERE i.kind = 'oidc' AND i.removed_at IS NULL AND substring(i.url FROM '^https://([^/]+)') = p_host)
    WHEN 'saml' THEN EXISTS (SELECT 1 FROM pqr.idp i WHERE i.kind = 'saml' AND i.removed_at IS NULL AND substring(i.url FROM '^https://([^/]+)') = p_host)
    WHEN 'fp' THEN EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.removed_at IS NULL)
                OR EXISTS (SELECT 1 FROM pqr.supplier s WHERE s.domain = p_host)
    ELSE EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.port = p_port AND e.protocol = p_protocol AND e.removed_at IS NULL)
  END $$;

-- Edges. subject is a host (kind 'host': CDN, cloud and CA signals), a
-- supplier's zone ('zone': name servers, mail) or an identity provider's
-- issuer host ('idp'). A signal ending in '+conflict' had a rival provider
-- in its category, both kept at 0.6 times their confidence.
CREATE TABLE fp_edge (
  subject     text NOT NULL CHECK (subject = lower(subject)),
  kind        text NOT NULL CHECK (kind IN ('host', 'zone', 'idp')),
  category    text NOT NULL CHECK (category IN ('cdn', 'cloud', 'dns', 'email', 'ca', 'idp')),
  provider    text NOT NULL,
  signal      text NOT NULL,
  evidence    text NOT NULL,
  confidence  numeric(4, 3) NOT NULL CHECK (confidence > 0 AND confidence <= 1),
  observed_at timestamptz NOT NULL,          -- the newest signal it rests on
  PRIMARY KEY (subject, kind, category, provider)
);
CREATE INDEX fp_edge_provider ON fp_edge (category, provider) WHERE confidence >= 0.5;

-- What each subject was last classified from, and under which rules and
-- address lists (version: the rules' hash and the lists' SHA-256), so a
-- change of either reclassifies everything and the refresh's logged diff
-- explains it.
CREATE TABLE fp_subject (
  subject       text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('host', 'zone', 'idp')),
  signals_at    timestamptz,
  version       text NOT NULL,
  classified_at timestamptz NOT NULL DEFAULT now(),
  edges         int NOT NULL DEFAULT 0,
  PRIMARY KEY (subject, kind)
);

ALTER TABLE fp_edge ENABLE ROW LEVEL SECURITY;
ALTER TABLE fp_edge FORCE ROW LEVEL SECURITY;
ALTER TABLE fp_subject ENABLE ROW LEVEL SECURITY;
ALTER TABLE fp_subject FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON fp_edge FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON fp_subject FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY fe_service ON fp_edge FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY fs_service ON fp_subject FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
-- A buyer or supplier reads the edges of what it sees: an endpoint on the
-- host, the supplier whose zone it is, an identity provider on the host.
-- The subqueries run under the reader's own policies.
CREATE POLICY fe_read ON fp_edge FOR SELECT TO pqr_app USING (
  (buyer_reads() OR cur_role() = 'supplier') AND CASE kind
    WHEN 'host' THEN EXISTS (SELECT 1 FROM endpoint e WHERE e.host = subject AND e.removed_at IS NULL)
    WHEN 'zone' THEN EXISTS (SELECT 1 FROM supplier s WHERE s.domain = subject)
    ELSE EXISTS (SELECT 1 FROM idp i WHERE i.removed_at IS NULL AND substring(i.url FROM '^https://([^/]+)') = subject)
  END);
GRANT SELECT, INSERT, UPDATE, DELETE ON fp_edge, fp_subject TO pqr_app;

RESET ROLE;
RESET search_path;
