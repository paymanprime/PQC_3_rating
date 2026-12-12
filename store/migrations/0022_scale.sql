-- Stage 7, scale (plan, "The load at month 24"; X-11). Expand-only.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- Freshness by region: every region probes every TLS endpoint every day
-- (P1a), so each region's share of the TLS endpoints we monitor observed
-- from it within the window is alerted on separately; a region whose probes
-- stopped shows at once, though the others keep the overall share up.
-- Regions are those the planner has planned for in the last two days.
CREATE FUNCTION freshness_by_region(p_within interval)
RETURNS TABLE (region text, wanted bigint, fresh bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  WITH w AS (
    SELECT t.id FROM target t
     WHERE t.protocol = 'tls'
       AND EXISTS (SELECT 1 FROM endpoint e WHERE e.host = t.host AND e.port = t.port AND e.protocol = t.protocol AND e.removed_at IS NULL)),
  r AS (
    SELECT DISTINCT j.region FROM mon_job j WHERE j.day >= (now() AT TIME ZONE 'UTC')::date - 2),
  o AS (
    SELECT ob.region, count(DISTINCT ob.target_id) AS n
      FROM observation ob JOIN w ON w.id = ob.target_id
     WHERE ob.at > now() - p_within
     GROUP BY ob.region)
  SELECT r.region, (SELECT count(*) FROM w), coalesce(o.n, 0)
    FROM r LEFT JOIN o ON o.region = r.region
   WHERE is_service()
   ORDER BY r.region $$;
REVOKE ALL ON FUNCTION freshness_by_region(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freshness_by_region(interval) TO pqr_app;

-- A software channel's target carries its reference in the path; a Go
-- checksum-database key may be ML-DSA-44 (signed-note type 0x06, as in Go
-- 1.27's key list), about 1,760 characters (swsig.MaxRef).
ALTER TABLE target DROP CONSTRAINT target_path_check;
ALTER TABLE target ADD CONSTRAINT target_path_check CHECK (path = '' OR (path ~ '^/[!-~]*$'
  AND length(path) <= CASE WHEN protocol = 'swsig' THEN 2049 ELSE 512 END));

RESET ROLE;
RESET search_path;
