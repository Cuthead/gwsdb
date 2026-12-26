-- Migration 0024: drop the dead-weight ip_checks scan_id index.
--
-- idx_ip_checks_scan_id references the scan_id column, which points at the
-- scans table removed in migration 0007 -- zero queries reference it
-- (verified: no scan_id usage anywhere in src/ or functions/). On prod it
-- held 1.8M entries of dead weight and was the last dead index standing:
-- 0013 had already dropped idx_ip_checks_checked_at (0008's creation) and
-- 0014 idx_ip_checks_ip_ok, so ipHistory's ORDER BY is served by
-- idx_ip_checks_ip alone. Dropped manually on prod 2026-12-26 during the
-- 500 MB size-cap incident; freed pages went to the freelist, which does
-- NOT shrink the file or lift the cap (see the size-cap gotcha in AGENTS.md
-- -- the amount freed is unmeasurable: pragma_freelist_count is
-- SQLITE_AUTH-blocked through wrangler).
--
-- The second DROP is defensive only: no prod schema carries that index.
DROP INDEX IF EXISTS idx_ip_checks_scan_id;
DROP INDEX IF EXISTS idx_ip_checks_checked_at;
