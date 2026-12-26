-- Migration 0023: denormalize ptr_hostname onto ip_pool.
--
-- pool_snapshot rebuilds and /api/pool/changes deltas read the pool JOINed
-- with ptr_cache to attach PTR hostnames to rows. ptr_cache accumulated
-- 67k entries (it also serves ad-hoc /query lookups), so the join probe
-- now costs ~2 reads per pool row: the rebuild query reads 109k rows for
-- a 36.5k-row pool -- 3x the pool itself, and the top rows-read consumer.
--
-- Storing the joined string on ip_pool directly (maintained by
-- savePTR/savePTRBatch, which already UPDATE ip_pool.ptr_checked_at in the
-- same statements) drops both queries to single-table scans. ptr_cache
-- itself is unchanged: getPTR still serves /query reads from it with its
-- serve window.
ALTER TABLE ip_pool ADD COLUMN ptr_hostname TEXT;

UPDATE ip_pool SET ptr_hostname = (
	SELECT ptr_cache.ptr_hostname FROM ptr_cache WHERE ptr_cache.ip = ip_pool.ip
);
