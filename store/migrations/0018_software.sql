-- Stage 7, software signatures (plan, "Software signatures"; S-1). Expand-only.
--
-- A channel is a place a supplier publishes from: a package repository's
-- signature, a signing keyring, a code-signing certificate, a Sigstore
-- bundle, a container image, a Go checksum database's key. The supplier
-- declares its own (public to the buyers that monitor it); a buyer declares
-- one privately, as with endpoints; discovery may add one. The probe hosts
-- read each weekly (probe SW on targets of protocol 'swsig': host, path,
-- and the kind as the entity) and record which algorithms sign it, never
-- verifying the signatures themselves.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

CREATE TABLE sw_channel (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id uuid NOT NULL REFERENCES supplier,
  tenant_id   uuid REFERENCES tenant ON DELETE CASCADE,   -- the declaring buyer; NULL when the supplier declared it or discovery found it
  kind        text NOT NULL CHECK (kind IN ('openpgp', 'openpgp-keys', 'x509', 'sigstore', 'oci', 'gosumdb')),
  ref         text NOT NULL CHECK (length(ref) BETWEEN 1 AND CASE WHEN kind = 'gosumdb' THEN 2048 ELSE 500 END
                                   AND ref !~ '[[:space:][:cntrl:]]'),  -- as declared; a checksum-database key may be ML-DSA-44 (swsig.MaxRef)
  host        text NOT NULL CHECK (host ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'),
  path        text NOT NULL CHECK (path ~ '^/[!-~]*$' AND length(path) <= CASE WHEN kind = 'gosumdb' THEN 2049 ELSE 512 END),
  source      text NOT NULL CHECK (source IN ('supplier', 'buyer', 'discovered')),
  created_by  uuid,
  created_at  timestamptz NOT NULL DEFAULT now(),
  removed_at  timestamptz,
  CHECK ((tenant_id IS NULL) = (source <> 'buyer'))
);
CREATE UNIQUE INDEX sw_channel_live ON sw_channel (supplier_id, tenant_id, kind, host, path) NULLS NOT DISTINCT WHERE removed_at IS NULL;
CREATE INDEX sw_channel_target ON sw_channel (host, path, kind) WHERE removed_at IS NULL;
ALTER TABLE sw_channel ENABLE ROW LEVEL SECURITY;
ALTER TABLE sw_channel FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON sw_channel FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
-- As endpoints: a supplier's or discovered channel is visible to the
-- buyers that monitor the supplier and to the supplier; a buyer's only to
-- that buyer.
CREATE POLICY sc_read ON sw_channel FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND buyer_reads())
  OR (tenant_id IS NULL AND supplier_id = cur_supplier() AND cur_role() = 'supplier')
  OR (tenant_id IS NULL AND buyer_reads() AND EXISTS (SELECT 1 FROM tenant_supplier ts
       WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = sw_channel.supplier_id))
  OR is_service());
-- A buyer's owner or analyst declares for a supplier on its list, as
-- itself; a supplier's contact for itself, as itself; discovery as the
-- service. Nobody declares in another's name.
CREATE POLICY sc_ins ON sw_channel FOR INSERT TO pqr_app WITH CHECK (removed_at IS NULL AND (
  (tenant_id = cur_tenant() AND buyer_writes() AND source = 'buyer' AND created_by = cur_user() AND EXISTS (SELECT 1 FROM tenant_supplier ts
     WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = sw_channel.supplier_id))
  OR (tenant_id IS NULL AND source = 'supplier' AND cur_role() = 'supplier' AND supplier_id = cur_supplier() AND created_by = cur_user())
  OR (tenant_id IS NULL AND source = 'discovered' AND is_service())));
-- Only removal changes a channel, by whoever may declare it.
CREATE POLICY sc_upd ON sw_channel FOR UPDATE TO pqr_app
  USING ((tenant_id = cur_tenant() AND buyer_writes()) OR (tenant_id IS NULL AND source = 'supplier' AND cur_role() = 'supplier' AND supplier_id = cur_supplier())
         OR (tenant_id IS NULL AND is_service()))
  WITH CHECK ((tenant_id = cur_tenant() AND buyer_writes()) OR (tenant_id IS NULL AND source = 'supplier' AND cur_role() = 'supplier' AND supplier_id = cur_supplier())
         OR (tenant_id IS NULL AND is_service()));
GRANT SELECT, INSERT, UPDATE (removed_at) ON sw_channel TO pqr_app;

ALTER TABLE target DROP CONSTRAINT target_protocol_check;
ALTER TABLE target ADD CONSTRAINT target_protocol_check CHECK (protocol IN ('tls', 'ssh', 'smtp', 'dnssec', 'oidc', 'saml', 'fp', 'swsig'));

-- Targets: as migration 0017, and one for each live channel of a
-- monitored supplier, read by name like an identity provider's.
CREATE FUNCTION monitor_sync_channels() RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE n int;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  INSERT INTO target (host, port, protocol, path, entity)
    SELECT DISTINCT c.host, 443, 'swsig', c.path, c.kind FROM sw_channel c
     WHERE c.removed_at IS NULL
       AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                    WHERE ts.supplier_id = c.supplier_id AND (c.tenant_id IS NULL OR c.tenant_id = ts.tenant_id))
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END $$;
REVOKE ALL ON FUNCTION monitor_sync_channels() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION monitor_sync_channels() TO pqr_app;

CREATE OR REPLACE FUNCTION target_suppliers(p_target bigint) RETURNS TABLE (supplier_id uuid, domain text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT DISTINCT s.id, s.domain FROM target t JOIN supplier s ON
      (t.protocol IN ('dnssec', 'fp') AND s.domain = t.host)
   OR (t.protocol = 'fp' AND EXISTS (SELECT 1 FROM endpoint e WHERE e.supplier_id = s.id AND e.removed_at IS NULL AND e.host = t.host))
   OR (t.protocol = 'swsig' AND EXISTS (SELECT 1 FROM sw_channel c WHERE c.supplier_id = s.id AND c.removed_at IS NULL
         AND c.host = t.host AND c.path = t.path AND c.kind = t.entity))
   OR (t.protocol NOT IN ('dnssec', 'saml', 'fp', 'swsig') AND t.path = '' AND EXISTS (SELECT 1 FROM endpoint e WHERE e.supplier_id = s.id AND e.removed_at IS NULL
         AND e.host = t.host AND (e.port = t.port OR t.protocol = 'oidc')
         AND e.protocol = CASE WHEN t.protocol = 'oidc' THEN 'tls' ELSE t.protocol END))
   OR (t.protocol IN ('oidc', 'saml') AND EXISTS (SELECT 1 FROM idp i WHERE i.supplier_id = s.id AND i.removed_at IS NULL
         AND i.kind = t.protocol AND i.entity = t.entity AND rtrim(i.url, '/') = rtrim(target_url(t), '/')))
   WHERE is_service() AND t.id = p_target $$;

CREATE OR REPLACE FUNCTION target_visible(p_host text, p_port int, p_protocol text) RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT CASE p_protocol
    WHEN 'dnssec' THEN EXISTS (SELECT 1 FROM pqr.supplier s WHERE s.domain = p_host)
    WHEN 'oidc' THEN EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.port = 443 AND e.protocol = 'tls' AND e.removed_at IS NULL)
                  OR EXISTS (SELECT 1 FROM pqr.idp i WHERE i.kind = 'oidc' AND i.removed_at IS NULL AND substring(i.url FROM '^https://([^/]+)') = p_host)
    WHEN 'saml' THEN EXISTS (SELECT 1 FROM pqr.idp i WHERE i.kind = 'saml' AND i.removed_at IS NULL AND substring(i.url FROM '^https://([^/]+)') = p_host)
    WHEN 'fp' THEN EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.removed_at IS NULL)
                OR EXISTS (SELECT 1 FROM pqr.supplier s WHERE s.domain = p_host)
    WHEN 'swsig' THEN EXISTS (SELECT 1 FROM pqr.sw_channel c WHERE c.host = p_host AND c.removed_at IS NULL)
    ELSE EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.port = p_port AND e.protocol = p_protocol AND e.removed_at IS NULL)
  END $$;

RESET ROLE;
RESET search_path;

-- Method 1.3's notice and the date it comes into force (Stage 7 plan,
-- "Release": 1 August and 1 September 2028), as for 1.1: until both are
-- set, 1.3 is neither previewed nor used.
INSERT INTO flag (name, value, changed_by) VALUES ('method13_notice', 'null', 'migration 0018'),
  ('method13_from', 'null', 'migration 0018') ON CONFLICT (name) DO NOTHING;
