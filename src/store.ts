// D1-facing primitives used by functions/ingest.ts. Unlike
// internal/store/queries.go's SaveScan, insertScan/insertCheckRows aren't
// one function wrapping everything in a single transaction -- D1's
// atomicity primitive (env.DB.batch()) requires every statement to be bound
// upfront in one call, and a scan's check rows are chunked across multiple
// batch() calls (MAX_BATCH). The trade-off: a crash partway through can
// leave a scans row with fewer ip_checks rows than a fully-succeeded run
// would have, rather than Go's all-or-nothing guarantee -- acceptable so
// far, revisit if it bites in practice.
import { ipToHex, prefixToRange } from "./ipAddr";
import { type CheckRow, coalesceCheckRows } from "./checkRows";
import type {
	ASNCacheEntry,
	HostCacheEntry,
	IPCheckHistoryRow,
	IPStatus,
	PTRCacheEntry,
	Stats,
} from "./types";

// joinStrings packs multiple values for storage in a single "; "-joined
// TEXT column (ptr_cache.ptr_hostname, host_cache.ipv4/ipv6) -- mirrors
// store.JoinStrings.
function joinStrings(values: string[]): string {
	return values.join("; ");
}

const MAX_BATCH = 500; // comfortably under D1's 1,000/batch free-tier cap

function bumpPoolRevision(db: D1Database): D1PreparedStatement {
	return db.prepare(`UPDATE pool_revision SET version = version + 1 WHERE singleton = 1`);
}

function toSQLiteDateTime(d: Date | null): string | null {
	return d ? d.toISOString() : null;
}

export { type CheckRow, coalesceCheckRows };

// ON CONFLICT(ip, checked_at) DO NOTHING makes scanner retries idempotent:
// a flush whose checks already committed (insert succeeded, later stage
// failed) re-inserts nothing on retry. The SELECT's WHERE clause is also
// required by SQLite to parse an upsert after INSERT ... SELECT.
//
// Failures additionally dedupe against the pool row: a repeated failure only
// records once FAILURE_DEDUP_WINDOW_MS has passed since the pool row's last
// check, or immediately when the last check was ok (state transitions always
// record). Dead-but-pooled IPs are rechecked continuously by the recheck
// worker loops, and without this gate each pass wrote a check row + pool
// update + revision bump.
const insertCheckSQL = `INSERT INTO ip_checks (ip, ok, rtt_ms, reason, detail, checked_at, scan_mode)
	SELECT ?, ?, ?, ?, ?, ?, ?
	WHERE ? = 1 OR EXISTS (
		SELECT 1 FROM ip_pool WHERE ip = ? AND (last_check_ok != 0 OR last_checked_at < ?)
	)
	ON CONFLICT(ip, checked_at) DO NOTHING`;

// FAILURE_DEDUP_WINDOW_MS is how long a pool row stays "recently failed"
// after a recorded failure before another failure for the same IP records
// again. 24h keeps a dead IP's failure timeline at ~1 row/day instead of
// one per recheck pass -- scan workers densely re-probe curated Google
// ranges (most pool members are in them), so during a bad GFW stretch
// already-dead members alone could write 4+ rows/day each at the old 6h
// window and blow the free-tier write quota. Genuine ok->fail transitions
// always record immediately regardless of this window.
const FAILURE_DEDUP_WINDOW_MS = 24 * 60 * 60 * 1000;

// insertCheckRows writes rows in chunks of MAX_BATCH, each chunk atomic via
// db.batch() but not atomic across chunks -- see the module comment.
export async function insertCheckRows(db: D1Database, rows: CheckRow[]): Promise<void> {
	const successfulIPs = new Set(rows.filter((row) => row.ok).map((row) => row.ip));
	const dedupCutoff = toSQLiteDateTime(new Date(Date.now() - FAILURE_DEDUP_WINDOW_MS));
	for (let i = 0; i < rows.length; i += MAX_BATCH) {
		const chunk = rows.slice(i, i + MAX_BATCH);
		await db.batch(
			chunk.map((row) =>
				db
					.prepare(insertCheckSQL)
					.bind(
						row.ip,
						row.ok ? 1 : 0,
						row.rttMs,
						row.reason,
						row.detail,
						toSQLiteDateTime(row.checkedAt),
						row.scanMode,
						row.ok || successfulIPs.has(row.ip) ? 1 : 0,
						row.ip,
						dedupCutoff,
					),
			),
		);
	}
}

// POOL_UPSERT_CHUNK caps how many statements one updatePoolBatch db.batch()
// call covers. D1 Free caps db.batch() at 1,000 statements; 400 is safely under.
const POOL_UPSERT_CHUNK = 400;

// updatePoolBatch incrementally updates ip_pool directly from the incoming
// batch of checks. Unlike the old refreshPoolForIPs (which re-scanned all
// historical ip_checks rows for every touched IP with 3 window functions —
// executing 169 complex queries and reading 12M rows per ingest), this executes
// direct PK upserts/updates on ip_pool using db.batch():
// - ok = 1 checks: INSERT INTO ip_pool ... ON CONFLICT(ip) DO UPDATE
// - ok = 0 checks: UPDATE ip_pool SET last_checked_at=?, last_check_ok=0 WHERE ip=?
// Total queries per ingest stays near the number of distinct touched IPs.
// history_count is maintained incrementally -- incremented by the number of
// rows newer than the pool row's previous last_checked_at, an indexed range
// that per-IP-per-flush is 1-2 rows, instead of recounting the IP's whole
// history (~70 rows read per upsert, ~1M rows/day -- SQLite evaluates VALUES
// subqueries on every attempted insert, including the 99% that take the ON
// CONFLICT DO UPDATE branch and discard them). The fresh-INSERT branch stores
// a constant 1 instead: a genuinely new pool row's only ip_checks rows are
// this batch's 1-2, and the rare re-added-after-eviction IP under-counts
// until pruneCheckHistory's recompute snaps the count back to exact (an
// under-count only ever delays pruning/eviction, never triggers it early).
// Over-counts (retry flushes whose inserts were ON CONFLICT no-ops) also
// only ever trigger pruning early, which the same recompute corrects.
//
// The failure UPDATE carries the same dedup gate as insertCheckSQL so a gated
// insert never has a dangling pool update: it only fires on an ok->fail
// transition or once FAILURE_DEDUP_WINDOW_MS has elapsed.
const failureGateSQL = `(last_check_ok != 0 OR last_checked_at < ?)`;
const historyCountIncrSQL = `ip_pool.history_count + (
	SELECT COUNT(*) FROM ip_checks WHERE ip = ip_pool.ip AND checked_at > ip_pool.last_checked_at
)`;
export async function updatePoolBatch(db: D1Database, rows: CheckRow[]): Promise<void> {
	const byIP = new Map<string, { latest: CheckRow; success: CheckRow | null }>();
	const dedupCutoff = toSQLiteDateTime(new Date(Date.now() - FAILURE_DEDUP_WINDOW_MS));
	for (const row of coalesceCheckRows(rows)) {
		const state = byIP.get(row.ip);
		if (!state) byIP.set(row.ip, { latest: row, success: row.ok ? row : null });
		else {
			state.latest = row;
			if (row.ok) state.success = row;
		}
	}
	const uniqueRows = [...byIP.values()];
	if (uniqueRows.length === 0) return;

	for (let i = 0; i < uniqueRows.length; i += POOL_UPSERT_CHUNK) {
		const chunk = uniqueRows.slice(i, i + POOL_UPSERT_CHUNK);
		const statements = chunk.map(({ latest, success }) => {
			const isIPv6 = latest.ip.includes(":") ? 1 : 0;
			const latestTS = toSQLiteDateTime(latest.checkedAt);
			if (success) {
				const successTS = toSQLiteDateTime(success.checkedAt);
				return db
					.prepare(
						`INSERT INTO ip_pool (ip, is_ipv6, scan_mode, first_seen, last_seen, last_rtt_ms, times_seen, last_checked_at, last_check_ok, revision, history_count)
						 VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, (SELECT version FROM pool_revision WHERE singleton = 1), 1)
						 ON CONFLICT(ip) DO UPDATE SET
							scan_mode = excluded.scan_mode,
							last_seen = excluded.last_seen,
							last_rtt_ms = excluded.last_rtt_ms,
							times_seen = ip_pool.times_seen + 1,
							last_checked_at = excluded.last_checked_at,
							last_check_ok = excluded.last_check_ok,
							revision = excluded.revision,
							history_count = ${historyCountIncrSQL}`,
					)
					.bind(
						latest.ip,
						isIPv6,
						success.scanMode,
						successTS,
						successTS,
						success.rttMs ?? 0,
						latestTS,
						latest.ok ? 1 : 0,
					);
			}
			return db
				.prepare(
					`UPDATE ip_pool SET
						last_checked_at = ?,
						last_check_ok = 0,
						revision = (SELECT version FROM pool_revision WHERE singleton = 1),
						history_count = ${historyCountIncrSQL}
					 WHERE ip = ? AND ${failureGateSQL}`,
				)
				.bind(latestTS, latest.ip, dedupCutoff);
		});
		await db.batch([bumpPoolRevision(db), ...statements]);
	}
}

// CHECK_HISTORY_RETENTION caps how many ip_checks rows survive per IP.
// functions/query.ts paginates through this retained window, and ip_pool's
// first_seen/times_seen are allowed to drift to "within the retained window"
// rather than true lifetime values.
export const CHECK_HISTORY_RETENTION = 300;
// D1 allows at most 100 bound parameters per statement. Reserve one for the
// retention threshold, leaving 99 IP placeholders per DELETE.
const PRUNE_IP_CHUNK = 99;

// pruneCheckHistory deletes rows beyond CHECK_HISTORY_RETENTION only for IPs
// whose maintained count says pruning is necessary. Once an IP's retained
// window contains no success, it also leaves ip_pool; reset_version tells
// delta clients to replace snapshots that still contain the deleted row.
export async function pruneCheckHistory(db: D1Database, ips: string[]): Promise<void> {
	const unique = [...new Set(ips)];
	for (let i = 0; i < unique.length; i += PRUNE_IP_CHUNK) {
		const chunk = unique.slice(i, i + PRUNE_IP_CHUNK);
		const placeholders = chunk.map(() => "?").join(",");
		const { results: overLimit } = await db
			.prepare(`SELECT ip FROM ip_pool WHERE ip IN (${placeholders}) AND history_count > ?`)
			.bind(...chunk, CHECK_HISTORY_RETENTION)
			.all<{ ip: string }>();
		if (overLimit.length > 0) {
			const prunePlaceholders = overLimit.map(() => "?").join(",");
			await db.batch([
				db
					.prepare(
						`DELETE FROM ip_checks
						 WHERE id IN (
							SELECT id FROM (
								SELECT id, ROW_NUMBER() OVER (PARTITION BY ip ORDER BY checked_at DESC, id DESC) AS rn
								FROM ip_checks
								WHERE ip IN (${prunePlaceholders})
							)
							WHERE rn > ?
						 )`,
					)
					.bind(...overLimit.map((row) => row.ip), CHECK_HISTORY_RETENTION),
				db
					.prepare(
						`UPDATE ip_pool SET history_count = (
							SELECT COUNT(*) FROM ip_checks WHERE ip_checks.ip = ip_pool.ip
						) WHERE ip IN (${prunePlaceholders})`,
					)
					.bind(...overLimit.map((row) => row.ip)),
			]);
		}

		const { results: dead } = await db
			.prepare(
				`SELECT ip_pool.ip FROM ip_pool
				 WHERE ip_pool.ip IN (${placeholders})
					AND (history_count >= ? OR last_seen < datetime('now', '-90 days'))
					AND NOT EXISTS (
						SELECT 1 FROM ip_checks
						WHERE ip_checks.ip = ip_pool.ip AND ip_checks.ok = 1
					)`,
			)
			.bind(...chunk, CHECK_HISTORY_RETENTION)
			.all<{ ip: string }>();
		if (dead.length === 0) continue;
		const deadPlaceholders = dead.map(() => "?").join(",");
		await db.batch([
			bumpPoolRevision(db),
			db.prepare(`UPDATE pool_revision SET reset_version = version WHERE singleton = 1`),
			db
				.prepare(
					`DELETE FROM ip_pool
					 WHERE ip IN (${deadPlaceholders})
						AND NOT EXISTS (
							SELECT 1 FROM ip_checks
							WHERE ip_checks.ip = ip_pool.ip AND ip_checks.ok = 1
						)`,
				)
				.bind(...dead.map((row) => row.ip)),
			// Delete the evicted IP's check history too. The pool row is gone
			// (guarded by the NOT EXISTS above), so keeping its all-failure
			// history would orphan it forever -- every eviction used to leave
			// up to CHECK_HISTORY_RETENTION rows that nothing ever deleted
			// again, growing the file monotonically (a contributor to the
			// Dec 2026 500 MB cap incident). The NOT EXISTS on ip_pool
			// re-checks at delete time: if a success raced in and kept the
			// pool row alive, its history stays too.
			db
				.prepare(
					`DELETE FROM ip_checks
					 WHERE ip IN (${deadPlaceholders})
						AND NOT EXISTS (
							SELECT 1 FROM ip_pool WHERE ip_pool.ip = ip_checks.ip
						)`,
				)
				.bind(...dead.map((row) => row.ip)),
		]);
	}
}

// isKnownGood reports whether ip belongs to the maintained known-good pool.
// The primary-key lookup avoids retaining a write-amplifying ip_checks index
// solely for failed ad-hoc rechecks.
export async function isKnownGood(db: D1Database, ip: string): Promise<boolean> {
	const row = await db.prepare(`SELECT EXISTS(SELECT 1 FROM ip_pool WHERE ip = ?) AS e`).bind(ip).first<{ e: number }>();
	return row?.e === 1;
}

// allKnownGoodIPs was folded into src/pool.ts's snapshotKnownGoodIPs (the
// scanner's GET /ingest now serves from the pool_snapshot render cache).

// topIPsForPublish returns up to limit IPs of the given address family
// (4 or 6) to publish as DNS records, most-seen first with lowest RTT
// breaking ties -- ports internal/store/queries.go's TopIPsForPublish. Only
// IPs whose most recent check succeeded and that have a measured RTT are
// returned, so a known-dead or unmeasured IP is never published.
export async function topIPsForPublish(db: D1Database, family: 4 | 6, limit: number): Promise<string[]> {
	const isIPv6 = family === 6 ? 1 : 0;
	const { results } = await db
		.prepare(
			`SELECT ip FROM ip_pool
			WHERE is_ipv6 = ? AND last_check_ok = 1 AND last_rtt_ms IS NOT NULL
			ORDER BY times_seen DESC, last_rtt_ms ASC
			LIMIT ?`,
		)
		.bind(isIPv6, limit)
		.all<{ ip: string }>();
	return results.map((r) => r.ip);
}

// --- Read-path queries for the home/scans pages (ports of the matching
// functions in internal/store/queries.go). ---

function fromSQLiteDateTime(s: string | null): Date | null {
	return s ? new Date(s) : null;
}

// splitStrings unpacks a "; "-joined column (ptr_cache.ptr_hostname) back
// into individual values -- mirrors store.SplitStrings. [] for "".
function splitStrings(joined: string): string[] {
	return joined ? joined.split("; ") : [];
}

interface IPPoolRow {
	ip: string;
	revision: number;
	is_ipv6: number;
	scan_mode: string | null;
	first_seen: string | null;
	last_seen: string | null;
	last_rtt_ms: number | null;
	times_seen: number;
	last_checked_at: string | null;
	last_check_ok: number | null;
	ptr_hostname?: string | null;
}

function rowToIPStatus(row: IPPoolRow): IPStatus {
	return {
		ip: row.ip,
		revision: row.revision,
		isIPv6: row.is_ipv6 !== 0,
		scanMode: row.scan_mode ?? "",
		firstSeen: fromSQLiteDateTime(row.first_seen),
		lastSeen: fromSQLiteDateTime(row.last_seen),
		lastRttMs: row.last_rtt_ms ?? 0,
		timesSeen: row.times_seen,
		lastCheckedAt: fromSQLiteDateTime(row.last_checked_at),
		hasCheck: row.last_check_ok !== null,
		lastCheckOk: row.last_check_ok === 1,
		ptrHostname: splitStrings(row.ptr_hostname ?? ""),
	};
}

// IPStatusFor returns the rolling reachability record for a single IP, if known.
export async function ipStatusFor(db: D1Database, ip: string): Promise<IPStatus | null> {
	const row = await db
		.prepare(
			`SELECT ip, revision, is_ipv6, scan_mode, first_seen, last_seen, last_rtt_ms, times_seen, last_checked_at, last_check_ok
			FROM ip_pool WHERE ip = ?`,
		)
		.bind(ip)
		.first<IPPoolRow>();
	return row ? rowToIPStatus(row) : null;
}

// overview computes the home page's summary stats. totalKnownIPs/totalChecks
// are display-only scoreboard numbers, so they're served from totals persisted
// on the pool_revision singleton row (migration 0020) and recomputed at most
// once per OVERVIEW_TOTALS_TTL -- a full ip_pool scan (~24k rows read) only on
// that recompute. This used to be a per-colo caches.default entry (24h TTL,
// ~36 scan/day from colo misses) and before that a scan on every render;
// /api/pool and /api/pool/changes both call overview per render, and those
// endpoints' own version-keyed response caches miss on nearly every scanner
// flush (pool_revision moves ~constantly), so any cache keyed tighter than
// this TTL just re-scans.
//
// totalChecks is SUM(times_seen), i.e. total successful checks across all
// IPs -- semantically "how many times have we confirmed IPs reachable"
// rather than "how many probe results exist" (which includes failures).
//
// lastCheckAt/scanMode stay live: reading the newest ip_checks row by rowid
// tail is a 1-row seek, so freshness where a visitor would actually notice
// it costs ~nothing.
const OVERVIEW_TOTALS_TTL_MS = 6 * 60 * 60 * 1000;

interface OverviewAggregates {
	totalKnownIPs: number;
	totalChecks: number;
}

// overview totals persist-failure backoff: when the write side is dead
// (quota exhausted, D1 outage) the fire-and-forget UPDATE never lands,
// totals_at stays stale, and every overview call would re-scan all of
// ip_pool (~25k rows each, 32+/day = 0.8M reads burned while writes were
// already blocked). After a persist failure, serve the stale persisted
// totals without recomputing for this window instead.
let overviewTotalsPersistFailedAt = 0;
const OVERVIEW_PERSIST_BACKOFF_MS = 10 * 60 * 1000;

async function cachedOverviewAggregates(db: D1Database, waitUntil?: WaitUntil): Promise<OverviewAggregates> {
	interface RevisionRow {
		version: number;
		total_ips: number | null;
		total_checks: number | null;
		totals_at: string | null;
	}
	const backoffActive = Date.now() - overviewTotalsPersistFailedAt < OVERVIEW_PERSIST_BACKOFF_MS;
	const row = await db
		.prepare(`SELECT version, total_ips, total_checks, totals_at FROM pool_revision WHERE singleton = 1`)
		.first<RevisionRow>();
	const fresh =
		row?.totals_at !== null &&
		row?.totals_at !== undefined &&
		Date.now() - new Date(row.totals_at).getTime() < OVERVIEW_TOTALS_TTL_MS;
	// backoffActive also serves stale numbers: totals are display-only
	// scoreboard values allowed to lag by design.
	if (row && (fresh || backoffActive)) {
		return { totalKnownIPs: row.total_ips ?? 0, totalChecks: row.total_checks ?? 0 };
	}
	const agg = await db
		.prepare(`SELECT COUNT(*) AS totalKnownIPs, COALESCE(SUM(times_seen), 0) AS totalChecks FROM ip_pool`)
		.first<OverviewAggregates>();
	const out: OverviewAggregates = {
		totalKnownIPs: agg?.totalKnownIPs ?? 0,
		totalChecks: agg?.totalChecks ?? 0,
	};
	// Persist through the caller's waitUntil when available (see the
	// WaitUntil comment above for why a floating promise is not enough).
	// Without context (tests, internal callers) fall back to void -- the
	// stale-serve backoff below bounds the damage if it never lands.
	const persist = db
		.prepare(`UPDATE pool_revision SET total_ips = ?, total_checks = ?, totals_at = ? WHERE singleton = 1`)
		.bind(out.totalKnownIPs, out.totalChecks, toSQLiteDateTime(new Date()))
		.run()
		.catch((err: unknown) => {
			overviewTotalsPersistFailedAt = Date.now();
			console.error("overview: persist totals:", err);
		});
	if (waitUntil) waitUntil(persist);
	return out;
}

// WaitUntil registers a promise on the current invocation so the runtime
// keeps the isolate (and its in-flight I/O) alive until it settles. Pages
// Functions' context.waitUntil is the only implementation. Overview's
// totals persist MUST be registered through it: a floating `void`ed
// promise is cancelled once the response is returned and the invocation's
// registered work settles, so the UPDATE only landed when some other
// waitUntil work happened to keep the isolate alive -- totals_at advanced
// intermittently, and the 6h recompute gate degenerated into a recompute
// roughly every hour (22 full ip_pool scans/day, 856k rows read, instead
// of the intended 4 -- insights, Dec 2026).
export type WaitUntil = (promise: Promise<unknown>) => void;

export async function overview(db: D1Database, waitUntil?: WaitUntil): Promise<Stats> {
	const [agg, lastCheck] = await Promise.all([
		cachedOverviewAggregates(db, waitUntil),
		db
			.prepare(`SELECT checked_at, scan_mode FROM ip_checks ORDER BY id DESC LIMIT 1`)
			.first<{ checked_at: string | null; scan_mode: string | null }>(),
	]);
	return {
		totalKnownIPs: agg.totalKnownIPs,
		totalChecks: agg.totalChecks,
		lastCheckAt: lastCheck ? fromSQLiteDateTime(lastCheck.checked_at) : null,
		scanMode: lastCheck?.scan_mode ?? "",
	};
}

// poolVersion returns the latest published ip_pool revision. Check and PTR
// writers allocate one revision per logical batch, allowing clients to query
// rows changed after a prior snapshot.
export async function poolVersion(db: D1Database): Promise<number> {
	const row = await db.prepare(`SELECT version AS v FROM pool_revision WHERE singleton = 1`).first<{ v: number }>();
	return row?.v ?? 0;
}

export async function poolResetVersion(db: D1Database): Promise<number> {
	const row = await db
		.prepare(`SELECT reset_version AS v FROM pool_revision WHERE singleton = 1`)
		.first<{ v: number }>();
	return row?.v ?? 0;
}

// listKnownIPsSortColumns whitelists the columns listKnownIPs may sort by,
// mapping the caller-facing key to the actual SQL expression -- sortBy is
// caller-controlled (query param), so it must never be interpolated directly.
const listKnownIPsSortColumns: Record<string, string> = {
	ip: "ip",
	ptr: "ptr_hostname",
	status: "last_check_ok",
	first_seen: "first_seen",
	last_seen: "last_seen",
	rtt: "last_rtt_ms",
};

export interface ListKnownIPsOptions {
	onlyUp?: boolean;
	// family, if 4 or 6, restricts results to that IP address family; any
	// other value (including undefined) returns both.
	family?: number;
	// search, if non-empty, restricts results to IPs whose address or
	// cached PTR hostname contains it (case-insensitive via LIKE).
	search?: string;
	sortBy?: string;
	sortDesc?: boolean;
	limit?: number;
}

// writePoolSnapshotD1 rebuilds pool_snapshot entirely D1-side: one atomic
// db.batch of [DELETE, INSERT...SELECT] where the INSERT chunks the pool
// into ~90KB payloads via a running-sum window and serializes each row with
// json_object. The worker binds ~50 bytes total -- its CPU stays at ~1ms
// regardless of pool size.
//
// This replaced two earlier designs that both blew the free tier's 10ms
// CPU/invocation wall as the pool grew past ~35k rows, freezing the
// snapshot: first row-by-row JS serialization (parse + map + stringify
// ~80ms), then "serialize in SQLite, slice and bind in the worker" --
// binding 120 statements x 60KB (~7MB of string copies) was still enough
// CPU to get the write killed mid-flight (1102) on every rebuild attempt,
// leaving the snapshot stale and every stale-finding caller re-reading
// ~109k rows. Here SQLite does the chunking, serialization, and insertion;
// the worker never touches the payload.
//
// Row shape must exactly match what /api/pool serves and home.js expects
// (IPRow minus country). ptrList is rebuilt from the "; "-joined
// ip_pool.ptr_hostname column (migration 0023; no ptr_cache join -- the
// join's ~2 probes per pool row made the rebuild read 3x the pool size).
// DNS names cannot contain quotes or backslashes; both are stripped
// defensively anyway (json() would reject the array otherwise).
//
// The ordered subquery feeds the window in last_seen DESC order; LIMIT -1
// forces materialization so ORDER BY is honored rather than flattened away.
export async function writePoolSnapshotD1(db: D1Database, version: number, generatedAt: string): Promise<void> {
	await db.batch([
		db.prepare(`DELETE FROM pool_snapshot`),
		db.prepare(
			`INSERT INTO pool_snapshot (id, version, generated_at, payload)
			WITH ordered AS (
				SELECT json_object(
					'ip', ip,
					'revision', revision,
					'ptrList', json(CASE WHEN COALESCE(ptr_hostname, '') = '' THEN '[]'
						ELSE '["' || REPLACE(REPLACE(REPLACE(COALESCE(ptr_hostname, ''), '\\', ''), '"', ''), '; ', '","') || '"]' END),
					'status', CASE WHEN last_check_ok IS NULL THEN '-' WHEN last_check_ok = 1 THEN 'Reachable' ELSE 'Unreachable' END,
					'firstSeen', CASE WHEN first_seen IS NULL THEN '-' ELSE strftime('%Y-%m-%d %H:%M:%S', first_seen) END,
					'lastSeen', CASE WHEN last_seen IS NULL THEN '-' ELSE strftime('%Y-%m-%d %H:%M:%S', last_seen) END,
					'lastRttMs', COALESCE(last_rtt_ms, 0)
				) AS rj,
				ROW_NUMBER() OVER (ORDER BY last_seen DESC) AS rn
				FROM ip_pool
				LIMIT -1 OFFSET 0
			),
			chunked AS (
				SELECT rj,
					COALESCE(SUM(LENGTH(rj)) OVER (ORDER BY rn ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) / 90000 AS chunk
				FROM ordered
				LIMIT -1 OFFSET 0
			)
			-- json_object's JSON subtype does not survive the materialized
			-- CTE / window-function pass above (the LIMIT -1 OFFSET 0
			-- materialization stores rj in an ephemeral table, which strips
			-- it), so by aggregation time rj is plain TEXT and
			-- json_group_array would quote-encode every row as a string.
			-- json(rj) re-establishes the subtype from that TEXT right
			-- before the aggregate; the subtype loss is why the Dec 2026
			-- snapshot served ips:["{...}","{...}"] and broke the scanner
			-- feeders and the home page (verified with a local SQLite repro).
			SELECT chunk, ?, ?, json_group_array(json(rj)) FROM chunked GROUP BY chunk
			UNION ALL
			SELECT 0, ?, ?, '[]' WHERE NOT EXISTS (SELECT 1 FROM ip_pool)`,
		)
			.bind(version, generatedAt, version, generatedAt),
	]);
}

// listKnownIPs returns IPs from the tracked pool (ip_pool), along with each
// IP's cached PTR hostname(s) (empty if never resolved).
export async function listKnownIPs(db: D1Database, opts: ListKnownIPsOptions): Promise<IPStatus[]> {
	const col = listKnownIPsSortColumns[opts.sortBy ?? ""] ?? "last_seen";
	const dir = opts.sortDesc ? "DESC" : "ASC";

	let q = `SELECT ip, revision, is_ipv6, scan_mode, first_seen, last_seen, last_rtt_ms, times_seen, last_checked_at, last_check_ok, COALESCE(ptr_hostname, '') AS ptr_hostname
		FROM ip_pool`;

	const where: string[] = [];
	const args: unknown[] = [];
	if (opts.onlyUp) where.push(`(last_check_ok IS NULL OR last_check_ok = 1)`);
	if (opts.family === 4) where.push(`is_ipv6 = 0`);
	else if (opts.family === 6) where.push(`is_ipv6 = 1`);
	if (opts.search) {
		where.push(`(ip LIKE ? OR ptr_hostname LIKE ?)`);
		const pattern = `%${opts.search}%`;
		args.push(pattern, pattern);
	}
	if (where.length > 0) q += ` WHERE ${where.join(" AND ")}`;
	q += ` ORDER BY ${col} ${dir}, last_seen DESC`;
	if (opts.limit && opts.limit > 0) {
		q += ` LIMIT ?`;
		args.push(opts.limit);
	}

	const { results } = await db.prepare(q).bind(...args).all<IPPoolRow>();
	return results.map(rowToIPStatus);
}

// listKnownIPsChanged returns the current representation of rows touched in
// (afterRevision, throughRevision]. Repeated mutations collapse naturally to
// one row, so no retained change-log table is needed.
export async function listKnownIPsChanged(
	db: D1Database,
	afterRevision: number,
	throughRevision: number,
	limit?: number,
): Promise<IPStatus[]> {
	let q = `SELECT ip, revision, is_ipv6, scan_mode, first_seen, last_seen, last_rtt_ms, times_seen, last_checked_at, last_check_ok, COALESCE(ptr_hostname, '') AS ptr_hostname
			FROM ip_pool
			WHERE revision > ? AND revision <= ?
			ORDER BY revision ASC, ip ASC`;
	// limit lets /api/pool/changes detect absurdly wide ranges (rollback
	// aftereffects, eviction waves) cheaply: the caller sees the cap hit and
	// answers reset instead of streaming a delta that costs a full-pool read.
	const args: unknown[] = [afterRevision, throughRevision];
	if (limit && limit > 0) {
		q += ` LIMIT ?`;
		args.push(limit);
	}
	const { results } = await db.prepare(q).bind(...args).all<IPPoolRow>();
	return results.map(rowToIPStatus);
}

// --- PTR / host / ASN caches, IP history -- ports of the matching
// functions in internal/store/queries.go, used by functions/query.ts and
// (PTR only) ptrRefresh.ts. ---

interface PTRCacheRow {
	ip: string;
	ptr_hostname: string | null;
	lookup_ok: number;
	ttl_seconds: number;
	checked_at: string;
}

// PTR_SERVE_WINDOW_MS bounds how long a cached PTR entry is served to
// /query readers without a live re-resolution. It deliberately ignores the
// observed DNS TTL (typically ~1h): the background round-robin refresh only
// re-queries each pool IP every ~30 days, so taking the TTL literally made
// nearly every query-page view of a pool IP a cache miss -- each miss paid a
// live DoH round trip plus a savePTR write batch (ptr_cache upsert +
// ip_pool.ptr_checked_at + a pool revision bump), ~12k times/day. The
// window matches the round-robin's 30d cadence so a first-touch refill and
// a round-robin refresh are the same event, not two: enumeration bots
// reading ~10k distinct IPs/day were re-resolving and rewriting every entry
// they touched (~30k rows written/day at a 7d window, the top write
// offender) -- the round-robin already refreshes everything on the same
// schedule, so the shorter window bought only latency, not freshness.
// Google's PTR records are stable enough that 30d-stale is invisible on a
// display-only field.
const PTR_SERVE_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

// getPTR returns a cached PTR/geo lookup for ip if present and not older than
// the serve window above. ttl_seconds is still stored (the observed DNS TTL)
// but no longer gates serving.
export async function getPTR(db: D1Database, ip: string): Promise<PTRCacheEntry | null> {
	const row = await db
		.prepare(`SELECT ip, ptr_hostname, lookup_ok, ttl_seconds, checked_at FROM ptr_cache WHERE ip = ?`)
		.bind(ip)
		.first<PTRCacheRow>();
	if (!row) return null;
	const checkedAt = fromSQLiteDateTime(row.checked_at)!;
	if (Date.now() - checkedAt.getTime() > PTR_SERVE_WINDOW_MS) return null;
	return {
		ip: row.ip,
		ptrHostnames: splitStrings(row.ptr_hostname ?? ""),
		lookupOk: row.lookup_ok !== 0,
		ttlSeconds: row.ttl_seconds,
		checkedAt,
	};
}

// savePTR upserts a PTR lookup result into the general cache and, in the
// same db.batch(), advances ip_pool.ptr_checked_at for that IP -- the
// round-robin cursor pendingIPsForPTRRefresh orders on. The ip_pool UPDATE is
// a harmless no-op for IPs not currently in ip_pool (e.g. ad-hoc /query?ip=
// lookups on an IP that isn't a pool member): see migration 0005's comment
// for why ptr_checked_at can't just be read off ptr_cache.checked_at instead.
//
// A pool revision bump (and the row's revision assignment) happens ONLY when
// the stored hostname string actually changes -- a PTR refresh that resolves
// to the same hostnames is invisible to every pool view, and bumping anyway
// moved pool_version on every query-page cache refill, invalidating the
// version-keyed /api/pool edge caches for all visitors (~12k bumps/day at the
// worst). The old hostname is read in a separate query (D1 caps bound
// parameters per statement well under the batch chunk size); for an IP with
// no ptr_cache row yet, a non-empty new hostname counts as changed, and two
// empty strings count as unchanged (a no-PTR result changes nothing
// displayed).
const ptrCacheUpsertSQL = `INSERT INTO ptr_cache (ip, ptr_hostname, lookup_ok, ttl_seconds, checked_at)
	VALUES (?, ?, ?, ?, ?)
	ON CONFLICT(ip) DO UPDATE SET
		ptr_hostname = excluded.ptr_hostname,
		lookup_ok    = excluded.lookup_ok,
		ttl_seconds  = excluded.ttl_seconds,
		checked_at   = excluded.checked_at`;

const ptrCursorUpdateSQL = `UPDATE ip_pool SET ptr_checked_at = ?, ptr_hostname = ? WHERE ip = ?`;
const ptrCursorRevisionUpdateSQL = `UPDATE ip_pool SET ptr_checked_at = ?, ptr_hostname = ?, revision = (SELECT version FROM pool_revision WHERE singleton = 1) WHERE ip = ?`;

// SELECT old hostnames for comparison, in chunks only because of D1's bound
// parameter cap per statement (not because of cost -- this reads one row per
// entry).
async function currentPTRHostnames(db: D1Database, ips: string[]): Promise<Map<string, string>> {
	const out = new Map<string, string>();
	for (let i = 0; i < ips.length; i += 95) {
		const chunk = ips.slice(i, i + 95);
		const placeholders = chunk.map(() => "?").join(",");
		const { results } = await db
			.prepare(`SELECT ip, COALESCE(ptr_hostname, '') AS h FROM ptr_cache WHERE ip IN (${placeholders})`)
			.bind(...chunk)
			.all<{ ip: string; h: string }>();
		for (const row of results) out.set(row.ip, row.h);
	}
	return out;
}

export async function savePTR(db: D1Database, e: PTRCacheEntry): Promise<void> {
	await savePTRBatch(db, [e]);
}

// PTR_BATCH_CHUNK caps how many entries one savePTRBatch db.batch() call
// covers. Each entry is 2 statements (cursor update + cache upsert), plus at
// most one revision bump per chunk, and D1's Free plan caps a batch() call
// at 1,000 statements -- 400 keeps every chunk at 801.
const PTR_BATCH_CHUNK = 400;

// savePTRBatch is savePTR for many IPs in one ptrRefresh.ts run --
// its TCP-pipelined resolver produces results for
// potentially thousands of IPs per invocation, and issuing one db.batch()
// (one D1 call/subrequest) per IP the way savePTR does would burn through
// the 50-subrequests-per-invocation limit exactly like the old fetch()-per-IP
// DoH approach did. Chunking into PTR_BATCH_CHUNK-sized batch() calls keeps
// the whole write phase at a handful of subrequests regardless of how many
// IPs were resolved.
export async function savePTRBatch(db: D1Database, entries: PTRCacheEntry[]): Promise<void> {
	if (entries.length === 0) return;
	const oldHostnames = await currentPTRHostnames(
		db,
		entries.map((e) => e.ip),
	);
	for (let i = 0; i < entries.length; i += PTR_BATCH_CHUNK) {
		const chunk = entries.slice(i, i + PTR_BATCH_CHUNK);
		let anyChanged = false;
		const statements = chunk.map((e) => {
			const checkedAt = toSQLiteDateTime(e.checkedAt);
			const hostname = joinStrings(e.ptrHostnames);
			const changed = (oldHostnames.get(e.ip) ?? "") !== hostname;
			anyChanged = anyChanged || changed;
			return [
				db
					.prepare(changed ? ptrCursorRevisionUpdateSQL : ptrCursorUpdateSQL)
					.bind(checkedAt, hostname, e.ip),
				db.prepare(ptrCacheUpsertSQL).bind(e.ip, hostname, e.lookupOk ? 1 : 0, e.ttlSeconds, checkedAt),
			];
		});
		// The bump leads the batch so changed rows read the freshly bumped
		// version in their revision assignment above.
		await db.batch(anyChanged ? [bumpPoolRevision(db), ...statements.flat()] : statements.flat());
	}
}

// pendingIPsForPTRRefresh returns up to limit ip_pool IPs due for a PTR
// refresh: either never checked (ptr_checked_at IS NULL, which sorts first
// on the index) or checked more than 30 days ago. Must stay two separate
// statements, not one `IS NULL OR < cutoff` query: the OR can't become an
// index range constraint, so SQLite falls back to scanning the whole
// idx_ip_pool_ptr_checked_at index (~7.8k rows read per call even when
// nothing is due -- the top rows-read offender in D1 metrics). Split apart,
// each half is a direct seek (EXPLAIN QUERY PLAN: SEARCH, not SCAN) that
// reads only matching rows and stops at LIMIT: the NULL half reads only
// never-checked rows, the range half only rows older than the cutoff.
// Order matches the old combined ORDER BY ptr_checked_at ASC: NULLs first,
// then oldest-checked-first.
export async function pendingIPsForPTRRefresh(db: D1Database, limit: number): Promise<string[]> {
	const { results: unchecked } = await db
		.prepare(`SELECT ip FROM ip_pool WHERE ptr_checked_at IS NULL ORDER BY ptr_checked_at ASC LIMIT ?`)
		.bind(limit)
		.all<{ ip: string }>();
	if (unchecked.length >= limit) return unchecked.map((r) => r.ip);
	const { results: stale } = await db
		.prepare(
			`SELECT ip FROM ip_pool WHERE ptr_checked_at < datetime('now', '-30 days') ORDER BY ptr_checked_at ASC LIMIT ?`,
		)
		.bind(limit - unchecked.length)
		.all<{ ip: string }>();
	return [...unchecked, ...stale].map((r) => r.ip);
}

interface HostCacheRow {
	hostname: string;
	ipv4: string | null;
	ipv6: string | null;
	lookup_ok: number;
	ttl_seconds: number;
	checked_at: string;
}

// HOST_SERVE_WINDOW_MS is getHost's equivalent of PTR_SERVE_WINDOW_MS -- see
// that comment. Forward A/AAAA records for 1e100.net hostnames are stable, so
// a long window keeps repeat /query hostname lookups at one row read
// instead of a live DoH refill + host_cache write each. At 24h the
// refill+rewrite ran ~6k/day under bot traffic, and even 7d still left
// ~7k/day (the hostname space being enumerated is large enough that
// amortization needs the full 30d); a stale forward record costs at most a
// wrong IP link on the hostname view, verifiable with the page's probe
// button.
const HOST_SERVE_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

// getHost returns a cached forward A/AAAA lookup for hostname if present and
// not older than the serve window above.
export async function getHost(db: D1Database, hostname: string): Promise<HostCacheEntry | null> {
	const row = await db
		.prepare(`SELECT hostname, ipv4, ipv6, lookup_ok, ttl_seconds, checked_at FROM host_cache WHERE hostname = ?`)
		.bind(hostname)
		.first<HostCacheRow>();
	if (!row) return null;
	const checkedAt = fromSQLiteDateTime(row.checked_at)!;
	if (Date.now() - checkedAt.getTime() > HOST_SERVE_WINDOW_MS) return null;
	return {
		hostname: row.hostname,
		ipv4: splitStrings(row.ipv4 ?? ""),
		ipv6: splitStrings(row.ipv6 ?? ""),
		lookupOk: row.lookup_ok !== 0,
		ttlSeconds: row.ttl_seconds,
		checkedAt,
	};
}

// saveHost upserts a forward A/AAAA lookup result into the cache.
export async function saveHost(db: D1Database, e: HostCacheEntry): Promise<void> {
	await db
		.prepare(
			`INSERT INTO host_cache (hostname, ipv4, ipv6, lookup_ok, ttl_seconds, checked_at)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(hostname) DO UPDATE SET
				ipv4        = excluded.ipv4,
				ipv6        = excluded.ipv6,
				lookup_ok   = excluded.lookup_ok,
				ttl_seconds = excluded.ttl_seconds,
				checked_at  = excluded.checked_at`,
		)
		.bind(
			e.hostname,
			joinStrings(e.ipv4),
			joinStrings(e.ipv6),
			e.lookupOk ? 1 : 0,
			e.ttlSeconds,
			toSQLiteDateTime(e.checkedAt),
		)
		.run();
}

interface ASNCacheRow {
	prefix: string;
	asn: number | null;
	as_name: string | null;
	country: string | null;
	lookup_ok: number;
	ttl_seconds: number;
	checked_at: string;
}

// getASN returns a cached ASN/prefix lookup covering ip, if present and not
// past its observed DNS TTL -- keyed by the announced prefix's address
// range rather than the exact ip (migration 0004), since every ip sharing a
// prefix has identical asn/asName/country and querying by point-in-range
// lets them share one cache entry instead of each paying their own Cymru
// DNS round trip. ORDER BY prefix_len DESC picks the most specific match in
// the rare case of overlapping announcements (longest-prefix-match, same as
// real routing). The returned entry's ip is the *queried* ip, not whatever
// ip originally triggered this prefix's cache row.
export async function getASN(db: D1Database, ip: string): Promise<ASNCacheEntry | null> {
	const point = ipToHex(ip);
	if (!point) return null;
	const row = await db
		.prepare(
			`SELECT prefix, asn, as_name, country, lookup_ok, ttl_seconds, checked_at
			FROM asn_cache
			WHERE is_ipv6 = ? AND range_start <= ? AND range_end >= ?
			ORDER BY prefix_len DESC LIMIT 1`,
		)
		.bind(ip.includes(":") ? 1 : 0, point, point)
		.first<ASNCacheRow>();
	if (!row) return null;
	const checkedAt = fromSQLiteDateTime(row.checked_at)!;
	if (Date.now() - checkedAt.getTime() > row.ttl_seconds * 1000) return null;
	return {
		ip,
		asn: row.asn ?? 0,
		asName: row.as_name ?? "",
		prefix: row.prefix,
		country: row.country ?? "",
		lookupOk: row.lookup_ok !== 0,
		ttlSeconds: row.ttl_seconds,
		checkedAt,
	};
}

// saveASN upserts an ASN/prefix lookup result into the cache, keyed by
// e.prefix (not e.ip) -- see getASN.
export async function saveASN(db: D1Database, e: ASNCacheEntry): Promise<void> {
	const range = prefixToRange(e.prefix);
	if (!range) {
		console.error(`asn: saveASN: invalid prefix ${JSON.stringify(e.prefix)} for ip ${e.ip}`);
		return;
	}
	await db
		.prepare(
			`INSERT INTO asn_cache (prefix, is_ipv6, range_start, range_end, prefix_len, asn, as_name, country, lookup_ok, ttl_seconds, checked_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(prefix) DO UPDATE SET
				asn         = excluded.asn,
				as_name     = excluded.as_name,
				country     = excluded.country,
				lookup_ok   = excluded.lookup_ok,
				ttl_seconds = excluded.ttl_seconds,
				checked_at  = excluded.checked_at`,
		)
		.bind(
			e.prefix,
			range.isIPv6 ? 1 : 0,
			range.start,
			range.end,
			range.prefixLen,
			e.asn || null,
			e.asName || null,
			e.country || null,
			e.lookupOk ? 1 : 0,
			e.ttlSeconds,
			toSQLiteDateTime(e.checkedAt),
		)
		.run();
}

interface IPHistoryRow {
	ip: string;
	ok: number;
	rtt_ms: number | null;
	reason: string | null;
	detail: string | null;
	checked_at: string | null;
	scan_mode: string | null;
}

// ipHistoryVersion is a cheap change signal for one IP's append-only check
// history. History pruning only removes rows older than the returned id, so a
// stable version also means the newest retained CHECK_HISTORY_RETENTION rows
// are unchanged.
export async function ipHistoryVersion(db: D1Database, ip: string): Promise<number> {
	const row = await db
		.prepare(`SELECT COALESCE(MAX(id), 0) AS version FROM ip_checks WHERE ip = ?`)
		.bind(ip)
		.first<{ version: number }>();
	return Number(row?.version ?? 0);
}

// ipHistory returns one page of ip's pass/fail checks, newest first.
export async function ipHistory(db: D1Database, ip: string, limit: number, offset: number): Promise<IPCheckHistoryRow[]> {
	const { results } = await db
		.prepare(
			`SELECT ip, ok, rtt_ms, reason, detail, checked_at, scan_mode
			FROM ip_checks
			WHERE ip = ?
			ORDER BY checked_at DESC, id DESC LIMIT ? OFFSET ?`,
		)
		.bind(ip, limit, offset)
		.all<IPHistoryRow>();
	return results.map((row) => ({
		ip: row.ip,
		ok: row.ok !== 0,
		rttMs: row.rtt_ms ?? 0,
		reason: row.reason ?? "",
		detail: row.detail ?? "",
		checkedAt: fromSQLiteDateTime(row.checked_at),
		scanMode: row.scan_mode ?? "",
	}));
}

// Rate limit kinds: "probe" for the on-demand probe button (functions/
// check.ts, per-UTC-minute) and "query" for the query page's live DNS
// lookups (functions/query.ts, per-UTC-hour).
export type RateLimitKind = "probe" | "query";

// "query" limits are counted in per-isolate memory rather than D1: the
// statement cost of a D1 counter (SELECT + INSERT ... ON CONFLICT per
// request, plus a window-cleanup DELETE) was ~50k rows read and ~29k rows
// written per day -- a third of the entire D1 write budget -- to rate-limit
// lookups that now cost a handful of row reads each (pool-IP short-circuit
// of the ASN gate + PTR/host serve-stale windows). The trade: an abusive
// client sprayed across many isolates gets limit x N. That's acceptable for
// an abuse backstop whose original purpose (migration 0019: an enumeration
// crawl rewriting cache rows) is structurally defused by the serve-stale
// windows, and the real cap on per-IP work is now the caches themselves.
const MEM_BUCKETS_MAX = 8192;
const memBuckets = new Map<string, { count: number; expires: number }>();

function memRateLimit(clientIP: string, limit: number, windowMs: number, now: number): boolean {
	const window = Math.floor(now / windowMs);
	const key = `${clientIP}|${window}`;
	let bucket = memBuckets.get(key);
	if (!bucket) {
		if (memBuckets.size >= MEM_BUCKETS_MAX) {
			// Drop expired buckets first; if that isn't enough (a flood of
			// distinct client IPs within one window), drop oldest-inserted.
			for (const [k, b] of memBuckets) {
				if (b.expires <= now) memBuckets.delete(k);
			}
			for (const [k] of memBuckets) {
				if (memBuckets.size < MEM_BUCKETS_MAX) break;
				memBuckets.delete(k);
			}
		}
		bucket = { count: 0, expires: (window + 1) * windowMs };
		memBuckets.set(key, bucket);
	}
	if (bucket.count >= limit) return false;
	bucket.count++;
	return true;
}

// "probe" cleanup DELETEs are sampled: the DELETE ran on every request
// purely to keep one client's stale window rows from lingering, but each
// execution costs a row read + write. Sampled per-client cleanup (expected
// once every ~33 requests per active client) plus a rare global sweep for
// clients that never come back keeps the table bounded for ~1/30th of the
// statement cost.
const PROBE_CLEANUP_PROBABILITY = 1 / 33;
const GLOBAL_CLEANUP_PROBABILITY = 1 / 2048;

// checkRateLimit enforces a per-client-IP counter for expensive
// client-triggered lookups -- see RateLimitKind. "query" counts in
// per-isolate memory (see memBuckets); "probe" stays in D1 -- the probe
// button drives a real synchronous probe against the China box, so its
// limit is worth keeping accurate across isolates, and its volume (~1-2k
// clicks/day) is far below the point where the D1 counter costs matter.
// Over-limit requests don't increment, so a blocked flood costs two reads
// and zero writes. There's a benign race under concurrent requests (two
// simultaneous clicks could both pass before either increments) --
// acceptable for a rate limit whose purpose is abuse prevention, not exact
// metering.
export async function checkRateLimit(
	db: D1Database,
	kind: RateLimitKind,
	clientIP: string,
	limit: number,
	windowMs: number,
): Promise<boolean> {
	const now = Date.now();
	if (kind === "query") {
		return memRateLimit(clientIP, limit, windowMs, now);
	}
	const window = new Date(Math.floor(now / windowMs) * windowMs).toISOString().slice(0, 16); // 'YYYY-MM-DDTHH:MM' (UTC bucket start)
	const roll = Math.random();
	if (roll < PROBE_CLEANUP_PROBABILITY) {
		await db
			.prepare(`DELETE FROM check_rate_limit WHERE kind = ? AND client_ip = ? AND window < ?`)
			.bind(kind, clientIP, window)
			.run();
	} else if (roll < PROBE_CLEANUP_PROBABILITY + GLOBAL_CLEANUP_PROBABILITY) {
		const cutoff = new Date(now - 2 * 24 * 60 * 60 * 1000).toISOString().slice(0, 16);
		await db.prepare(`DELETE FROM check_rate_limit WHERE window < ?`).bind(cutoff).run();
	}
	const row = await db
		.prepare(`SELECT count FROM check_rate_limit WHERE kind = ? AND client_ip = ? AND window = ?`)
		.bind(kind, clientIP, window)
		.first<{ count: number }>();
	if ((row?.count ?? 0) >= limit) return false;
	await db
		.prepare(
			`INSERT INTO check_rate_limit (kind, client_ip, window, count) VALUES (?, ?, ?, 1)
			ON CONFLICT(kind, client_ip, window) DO UPDATE SET count = count + 1`,
		)
		.bind(kind, clientIP, window)
		.run();
	return true;
}

export interface RecheckResult {
	ip: string;
	ok: boolean;
	rttMs: number | null;
	reason: string | null;
	detail: string | null;
	checkedAt: Date;
	scanMode: string;
}

// saveRecheckResult records the outcome of a single ad-hoc or on-demand
// probe: an ip_checks row (no owning scan — the scans table is gone). Ports
// internal/store/queries.go's SaveRecheck exactly, including its asymmetric
// branches. A failure is only recorded if the IP has some prior ok=1
// history (isKnownGood) -- probing arbitrary IPs can't grow permanent state
// for IPs nobody has ever seen reachable.
export async function saveRecheckResult(db: D1Database, r: RecheckResult): Promise<void> {
	if (r.ok) {
		await db
			.prepare(
				`INSERT INTO ip_checks (ip, ok, rtt_ms, reason, detail, checked_at, scan_mode)
				VALUES (?, 1, ?, 'recheck:ok', ?, ?, ?)
				ON CONFLICT(ip, checked_at) DO NOTHING`,
			)
			.bind(r.ip, r.rttMs, r.detail, toSQLiteDateTime(r.checkedAt), r.scanMode)
			.run();
		return;
	}

	if (!(await isKnownGood(db, r.ip))) return;

	const reason = r.reason
		? r.reason.startsWith("recheck:") || r.reason.startsWith("scan:")
			? r.reason
			: `recheck:${r.reason}`
		: "recheck:unknown";
	await db
			.prepare(
				`INSERT INTO ip_checks (ip, ok, rtt_ms, reason, detail, checked_at, scan_mode)
				VALUES (?, 0, NULL, ?, ?, ?, ?)
				ON CONFLICT(ip, checked_at) DO NOTHING`,
			)
		.bind(r.ip, reason, r.detail, toSQLiteDateTime(r.checkedAt), r.scanMode)
		.run();
}

// updatePoolForCheck is a lightweight single-IP pool update for on-demand
// probes (/check, /recheck/result). Instead of refreshPoolForIPs (which
// recomputes the entire ip_pool row from all ip_checks rows for that IP via
// window functions — ~5k rows read per call), this does a targeted UPDATE
// by primary key (1 row read). Only the columns that change on a single
// probe are touched: last_checked_at, last_check_ok, and on success also
// last_seen/last_rtt_ms/times_seen. If the IP isn't in ip_pool yet and the
// check succeeded, it INSERTs; if it failed and the IP isn't known, the
// caller (saveRecheckResult) already skipped the ip_checks insert, so
// there's nothing to update.
//
// Callers prune after this update so history_count stays exact enough for
// retention/eviction decisions and a pool row can be evicted as soon as its
// retained history becomes all failures. No FAILURE_DEDUP_WINDOW gate here
// unlike updatePoolBatch: on-demand probes are user-initiated and always
// worth recording.
export async function updatePoolForCheck(
	db: D1Database,
	ip: string,
	ok: boolean,
	rttMs: number | null,
	checkedAt: Date,
	scanMode: string,
): Promise<void> {
	const isIPv6 = ip.includes(":") ? 1 : 0;
	const ts = toSQLiteDateTime(checkedAt);

	// Try UPDATE first (common case: IP already in pool). reads 1 row by PK.
	const results = await db.batch([
		bumpPoolRevision(db),
		db
			.prepare(
			`UPDATE ip_pool SET
				last_checked_at = ?,
				last_check_ok = ?,
				last_rtt_ms = CASE WHEN ? THEN ? ELSE last_rtt_ms END,
				last_seen = CASE WHEN ? THEN ? ELSE last_seen END,
				times_seen = CASE WHEN ? THEN times_seen + 1 ELSE times_seen END,
				history_count = ip_pool.history_count + (
					SELECT COUNT(*) FROM ip_checks WHERE ip = ip_pool.ip AND checked_at > ip_pool.last_checked_at
				),
				revision = (SELECT version FROM pool_revision WHERE singleton = 1)
			 WHERE ip = ?`,
		)
			.bind(ts, ok ? 1 : 0, ok ? 1 : 0, rttMs ?? 0, ok ? 1 : 0, ts, ok ? 1 : 0, ip),
	]);
	const result = results[1];
	if (!result) throw new Error("pool update result missing");

	// IP not in pool and check succeeded: INSERT (mirrors refreshPoolForIPs's
	// HAVING times_seen > 0 gate — only reachable IPs belong in the pool).
	if (result.meta.changes === 0 && ok) {
		await db.batch([
			bumpPoolRevision(db),
			db
				.prepare(
				`INSERT INTO ip_pool (ip, is_ipv6, scan_mode, first_seen, last_seen, last_rtt_ms, times_seen, last_checked_at, last_check_ok, revision, history_count)
				 VALUES (?, ?, ?, ?, ?, ?, 1, ?, 1, (SELECT version FROM pool_revision WHERE singleton = 1),
					(SELECT COUNT(*) FROM ip_checks WHERE ip = ?))
				 ON CONFLICT(ip) DO UPDATE SET
					scan_mode = excluded.scan_mode,
					last_seen = excluded.last_seen,
					last_rtt_ms = excluded.last_rtt_ms,
					times_seen = ip_pool.times_seen + 1,
					last_checked_at = excluded.last_checked_at,
					last_check_ok = 1,
					revision = excluded.revision,
					history_count = (SELECT COUNT(*) FROM ip_checks WHERE ip = excluded.ip)`,
			)
				.bind(ip, isIPv6, scanMode, ts, ts, rttMs ?? 0, ts, ip),
		]);
	}
}
