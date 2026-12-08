-- Migration number: 0020
--
-- Persist the home page's two display-only scoreboard aggregates (total known
-- IPs, total successful checks) on the pool_revision singleton row.
--
-- overview() used to recompute COUNT(*)/SUM(times_seen) with a full ip_pool
-- scan (~24k rows) on every /api/pool and /api/pool/changes render that missed
-- the caches.default entry -- and because pool revision bumps on nearly every
-- scanner flush, those "version-keyed" response caches miss constantly. The
-- per-colo aggregate cache only softened this to ~36 full scans/day, still
-- ~870k rows read/day. With the totals stored here, overview() reads one row
-- and recomputes at most once per OVERVIEW_TOTALS_TTL (6h) -- 4 full scans/day.
--
-- NULL totals_at means "never computed"; the first overview() call after this
-- migration backfills once. The totals are allowed to lag the TTL window
-- (they were previously allowed to lag a full day behind via the edge cache).
ALTER TABLE pool_revision ADD COLUMN total_ips INTEGER;
ALTER TABLE pool_revision ADD COLUMN total_checks INTEGER;
ALTER TABLE pool_revision ADD COLUMN totals_at DATETIME;
