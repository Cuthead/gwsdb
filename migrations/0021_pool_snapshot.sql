-- Migration 0021: pool_snapshot -- server-side render cache for the
-- known-IP pool.
--
-- The crawler/nojs home-page renders and /api/pool full fetches were the
-- dominant D1 reader: each render re-queried all of ip_pool LEFT JOIN
-- ptr_cache (~27k-72k rows read) while the pool revision moved every few
-- seconds, so the version-keyed edge caches almost never hit. Bots
-- following the page's family/sortBy links alone burned ~5.9M rows/day.
--
-- pool_snapshot stores the rendered IPRow array as ~60KB JSON chunks (one
-- row per chunk, atomic DELETE+INSERT rebuild via one db.batch()). A
-- render reads the chunks (~85 rows) instead of the pool, and family/
-- sort filtering happens in TypeScript over the assembled rows. The
-- snapshot is rebuilt lazily by whichever request finds it missing or
-- older than SNAPSHOT_MAX_AGE; the scanner's hourly known-good fetch
-- (GET /ingest) doubles as a background refresher while it runs.
--
-- Interleaved rebuilds can't corrupt reads: db.batch() is atomic, and the
-- serve path only assembles chunks carrying the table's max version.
CREATE TABLE pool_snapshot (
	id INTEGER PRIMARY KEY,      -- chunk sequence; rebuild starts at 0
	version INTEGER NOT NULL,    -- pool revision the payload was rendered at
	generated_at TEXT NOT NULL,  -- ISO timestamp of the rebuild
	payload TEXT NOT NULL        -- one JSON array slice of IPRow objects
);
