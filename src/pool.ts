// Shared "known-IP pool" query + shaping logic behind both the home page's
// server-rendered crawler path (functions/index.ts) and /api/pool
// (functions/api/pool.ts) -- mirrors internal/web/server.go's loadPool.
//
// Since the 0021 pool_snapshot migration, loadPool serves from a chunked
// D1 snapshot of the rendered rows rather than re-querying ip_pool LEFT
// JOIN ptr_cache per request: full renders were the single largest D1
// reader (~27k-72k rows read each, ~5.9M/day from crawler link-following
// alone, since pool_revision churns every few seconds and version-keyed
// edge caches almost never hit). A snapshot serve costs ~85 chunk-row
// reads; family/sort filtering happens in TypeScript over the assembled
// rows. The snapshot is rebuilt (live query + atomic chunk rewrite) by
// whichever caller finds it missing or older than SNAPSHOT_MAX_AGE -- the
// scanner's hourly-ish GET /ingest doubles as the background refresher,
// so crawler traffic almost always finds a warm snapshot.
import { formatTime } from "./html";
import { listKnownIPsChanged, overview, poolVersion, writePoolSnapshotD1 } from "./store";
import type { WaitUntil } from "./store";
import type { IPStatus, Stats } from "./types";

export interface IPRow {
	ip: string;
	revision: number;
	ptrList: string[];
	// country/countryCode are NOT stored in the snapshot or shipped to the
	// browser (home.js decodes them client-side from ptrList -- see geo.js);
	// the crawler/nojs render (functions/index.ts) decodes them server-side
	// for the rows it actually renders. Optional here so both shapes share
	// one type.
	country?: string;
	countryCode?: string;
	status: string; // "Reachable" / "Unreachable" / "-"
	firstSeen: string;
	lastSeen: string;
	lastRttMs: number;
}

function statusFor(st: IPStatus): string {
	if (!st.hasCheck) return "-";
	return st.lastCheckOk ? "Reachable" : "Unreachable";
}

function toIPRow(st: IPStatus): IPRow {
	return {
		ip: st.ip,
		revision: st.revision,
		ptrList: st.ptrHostname,
		status: statusFor(st),
		firstSeen: formatTime(st.firstSeen),
		lastSeen: formatTime(st.lastSeen),
		lastRttMs: st.lastRttMs,
	};
}

export interface Pool {
	ips: IPRow[];
	scanMode: string;
	stats: Stats;
	// version is the pool revision the rows reflect -- always the
	// snapshot's own version now that loadPool rebuilds D1-side instead of
	// falling back to live renders.
	version: number;
	snapshot: boolean;
}

export interface LoadPoolOptions {
	// sortBy is one of the sort keys below (ip, ptr, status, first_seen,
	// last_seen, rtt, country) -- applied over the assembled rows in
	// TypeScript (the snapshot stores one natural order). Defaults to the
	// snapshot's natural order (last_seen DESC), matching the previous
	// SQL default.
	sortBy?: string;
	sortDesc?: boolean; // defaults to true, matching the pre-existing default
	family?: number; // 4 or 6 restricts to that address family; anything else is both
	// limit stops assembling rows after the N most recently reachable --
	// keeps a capped render's parse CPU proportional to the cap, not the
	// pool. Applies before the family filter, so a family view shows its
	// members among the top N overall.
	limit?: number;
}

// --- Snapshot storage -------------------------------------------------------

// SNAPSHOT_MAX_AGE bounds how long a snapshot is served without a rebuild.
// The scanner's known-good fetch (internal/scan/flush.go) refreshes well
// inside this window while it runs, so it mostly covers scanner downtime;
// crawler traffic then falls back to rebuilding on demand.
//
// Constraint when tuning this UP: a first-visit JS client syncs from the
// snapshot's version via /api/pool/changes, and a delta wider than
// CHANGES_RESET_LIMIT (3000 rows) is answered as reset -- which refetches
// the same stale snapshot and loops until the next rebuild. Revision-moved
// rows accrue at ~8 distinct IPs/min (insights, Dec 2026), so 330min
// bounds the worst-case first-visit delta at ~2.6k rows, just under the
// cap. If the revision write rate grows, this window or the reset limit
// must give.
const SNAPSHOT_MAX_AGE_MS = 330 * 60 * 1000;

// SNAPSHOT_REFRESH_MS is the (tighter) staleness bound the scanner's
// known-good fetch uses to decide whether to rebuild the snapshot while
// serving from it. A rebuild is the single most expensive recurring query
// in the system: measured ~311k rows read and ~425ms of SQL each (insights
// Dec 2026 -- the ROW_NUMBER sort, the running-sum window, and the GROUP
// BY each pass over the pool, multiplying the ~37k-row scan ~8x; the
// worker still only binds ~50 bytes). At the 45m fetch cadence a 130m
// threshold meant ~15 rebuilds/day = 4.67M rows read/day, three quarters
// of ALL D1 reads. 300m refreshes every ~5h (~4.8/day, ~1.5M/day);
// crawler/nojs pages see at most ~5.5h-stale data, and JS clients are
// unaffected -- their incremental sync reads live rows via
// /api/pool/changes.
const SNAPSHOT_REFRESH_MS = 300 * 60 * 1000;

interface SnapshotChunkRow {
	id: number;
	version: number;
	generated_at: string;
	payload: string;
}

interface PoolSnapshot {
	version: number;
	ageMs: number;
	rows: IPRow[];
	usable: boolean;
}

// In-flight rebuild memo: dedupes concurrent same-isolate rebuilds (a
// crawler burst finding a stale snapshot together). Cross-isolate races
// are harmless -- db.batch() is atomic, last writer wins, and the serve
// path only assembles chunks carrying the table's max version.
let refreshInFlight: Promise<void> | null = null;

// loadPoolSnapshot assembles the current pool_snapshot payload. Returns
// null when the table is empty -- or missing entirely (migration 0021 not
// applied yet) or otherwise unreadable -- so callers fall back to the
// pre-snapshot live-query behavior instead of erroring. limit, when set,
// stops parsing after that many rows -- the chunks are stored in the
// snapshot's natural order (last_seen DESC), so this yields the most
// recently reachable N rows and keeps a capped render's JSON.parse CPU
// proportional to the cap instead of the whole pool.
async function loadPoolSnapshot(db: D1Database, limit?: number): Promise<PoolSnapshot | null> {
	let results: SnapshotChunkRow[];
	try {
		({ results } = await db
			.prepare(`SELECT id, version, generated_at, payload FROM pool_snapshot ORDER BY id`)
			.all<SnapshotChunkRow>());
	} catch (err) {
		console.error("pool: snapshot read failed, serving live:", err);
		return null;
	}
	if (results.length === 0) return null;

	let maxVersion = results[0]!.version;
	for (const r of results) if (r.version > maxVersion) maxVersion = r.version;
	const parts = results.filter((r) => r.version === maxVersion);

	// Same shape guard as poolSnapshotPayload: "[\"" chunks are the Dec 2026
	// string-encoded bug shape; JSON.parse would succeed with string
	// elements and downstream row access would misbehave or throw.
	for (const p of parts) {
		if (p.payload !== "[]" && !p.payload.startsWith("[{")) {
			console.error("pool: snapshot chunk has bad shape, forcing rebuild");
			return null;
		}
	}

	const rows: IPRow[] = [];
	outer: for (const p of parts) {
		for (const row of JSON.parse(p.payload) as IPRow[]) {
			rows.push(row);
			if (limit && rows.length >= limit) break outer;
		}
	}
	const ageMs = Date.now() - new Date(parts[0]!.generated_at).getTime();
	return { version: maxVersion, ageMs, rows, usable: ageMs < SNAPSHOT_MAX_AGE_MS };
}

// poolSnapshotPayload is the zero-parse serve path for /api/pool: the
// chunks are already-serialized JSON arrays in exactly the response's row
// shape, so the ips body is assembled by string concatenation and the row
// count by scanning for the (always-first) "ip": key. Parsing + re-
// stringifying 25k rows (~4.5MB) cost 40-80ms of Worker CPU and blew the
// free tier's 10ms/invocation limit on every full fetch (100+ CPU-limit
// hits/day during a reset wave); this keeps a serve at ~2-5ms.
export interface PoolSnapshotPayload {
	version: number;
	ageMs: number;
	usable: boolean;
	ipsJSON: string;
	count: number;
}

export async function poolSnapshotPayload(db: D1Database): Promise<PoolSnapshotPayload | null> {
	let results: SnapshotChunkRow[];
	try {
		({ results } = await db
			.prepare(`SELECT id, version, generated_at, payload FROM pool_snapshot ORDER BY id`)
			.all<SnapshotChunkRow>());
	} catch (err) {
		console.error("pool: snapshot read failed:", err);
		return null;
	}
	if (results.length === 0) return null;

	let maxVersion = results[0]!.version;
	for (const r of results) if (r.version > maxVersion) maxVersion = r.version;
	const parts = results.filter((r) => r.version === maxVersion);

	// Shape guard, zero-parse: every chunk must be an array of OBJECTS
	// ("[{" or the empty pool's "[]"). A chunk starting with "[\"" is a
	// string-encoded row array -- the Dec 2026 json1-subtype bug shape
	// (see writePoolSnapshotD1), where each row got quote-wrapped and every
	// consumer (Go feeders' decode, home.js, extractIPs' "ip": scan) broke.
	// Without this guard a freshly-written bad snapshot holds usable=true
	// for SNAPSHOT_MAX_AGE_MS and no request ever rebuilds it; with it the
	// first serve flags it unusable and the caller's rebuild self-heals.
	for (const p of parts) {
		if (p.payload !== "[]" && !p.payload.startsWith("[{")) {
			console.error("pool: snapshot chunk has bad shape, forcing rebuild");
			return null;
		}
	}

	const inner: string[] = [];
	for (const p of parts) inner.push(p.payload.slice(1, -1));
	const ipsJSON = `[${inner.join(",")}]`;

	let count = 0;
	for (let pos = ipsJSON.indexOf('"ip":'); pos !== -1; pos = ipsJSON.indexOf('"ip":', pos + 5)) count++;

	const ageMs = Date.now() - new Date(parts[0]!.generated_at).getTime();
	return { version: maxVersion, ageMs, usable: ageMs < SNAPSHOT_MAX_AGE_MS, ipsJSON, count };
}

// extractIPs pulls just the ip fields from a serialized array -- the
// scanner's known-good fetch needs no other field, and an indexOf scan
// avoids paying a full JSON.parse in the /ingest request.
export function extractIPs(ipsJSON: string): string[] {
	const out: string[] = [];
	const needle = '"ip":"';
	for (let pos = ipsJSON.indexOf(needle); pos !== -1; pos = ipsJSON.indexOf(needle, pos + 1)) {
		const start = pos + needle.length;
		const end = ipsJSON.indexOf('"', start);
		if (end === -1) break;
		out.push(ipsJSON.slice(start, end));
	}
	return out;
}

// rebuildPoolSnapshot refreshes the snapshot D1-side (writePoolSnapshotD1:
// SQLite does the chunking, serialization, and insertion; the worker binds
// ~50 bytes) and returns the freshly written payload by reading it back.
// The write cannot be CPU-killed mid-flight -- the earlier designs that
// serialized or bound the payload in JS both crossed the free tier's 10ms
// CPU wall once the pool grew past ~35k rows (1102 mid-write, snapshot
// frozen, every stale-finding caller re-reading ~109k rows). Callers that
// PARSE the returned payload for their own response may still die past
// the wall; the write has already committed and the next request serves
// on the zero-parse path.
export async function rebuildPoolSnapshot(
	db: D1Database,
	version?: number,
): Promise<PoolSnapshotPayload | null> {
	if (refreshInFlight) {
		await refreshInFlight.catch(() => {});
		// Someone else's rebuild may have landed; serve whatever is now
		// current (age check is irrelevant here -- the caller was going to
		// rebuild anyway, and a just-written snapshot is as good as it gets).
		return poolSnapshotPayload(db);
	}
	const ver = version ?? (await poolVersion(db));
	const task = writePoolSnapshotD1(db, ver, new Date().toISOString()).catch((err: unknown) =>
		console.error("pool: snapshot refresh:", err),
	);
	refreshInFlight = task;
	try {
		await task;
	} finally {
		refreshInFlight = null;
	}
	return poolSnapshotPayload(db);
}

// --- Row filtering/sorting (formerly SQL) -----------------------------------

// sortKeys is the caller-facing sort whitelist -- sortBy comes from query
// params, so it must never reach anything other than this switch.
const sortKeys = new Set(["ip", "ptr", "status", "first_seen", "last_seen", "rtt", "country"]);

const statusRank: Record<string, number> = { "-": 0, Unreachable: 1, Reachable: 2 };

// sortIPRows replicates listKnownIPs' ORDER BY over assembled snapshot
// rows: primary key (whitelisted), then last_seen DESC as the tie-break,
// matching the old SQL's `, last_seen DESC` secondary sort. The snapshot's
// natural order (last_seen DESC) needs no re-sort. lastSeen/firstSeen are
// "YYYY-MM-DD HH:MM:SS" strings, so lexicographic order is chronological.
// Exported for functions/index.ts, which enriches rows with country
// server-side before sorting the (capped) rows it renders.
export function sortIPRows(ips: IPRow[], sortBy: string | undefined, sortDesc: boolean): IPRow[] {
	if (!sortBy || !sortKeys.has(sortBy)) return ips;
	const out = ips.slice();
	out.sort((a, b) => {
		let av: string | number;
		let bv: string | number;
		switch (sortBy) {
			case "ptr":
				av = a.ptrList.join("; ");
				bv = b.ptrList.join("; ");
				break;
			case "status":
				av = statusRank[a.status] ?? 0;
				bv = statusRank[b.status] ?? 0;
				break;
			case "rtt":
				av = a.lastRttMs;
				bv = b.lastRttMs;
				break;
			default: {
				const field =
					sortBy === "first_seen" ? "firstSeen" : sortBy === "last_seen" ? "lastSeen" : (sortBy as "ip" | "country");
				av = a[field] ?? "";
				bv = b[field] ?? "";
			}
		}
		let cmp: number;
		if (typeof av === "number" && typeof bv === "number") cmp = av - bv;
		else {
			const as = String(av).toLowerCase();
			const bs = String(bv).toLowerCase();
			cmp = as < bs ? -1 : as > bs ? 1 : 0;
		}
		if (cmp !== 0) return sortDesc ? -cmp : cmp;
		return a.lastSeen < b.lastSeen ? 1 : a.lastSeen > b.lastSeen ? -1 : 0;
	});
	return out;
}

// --- Public entry points ----------------------------------------------------

export async function loadPool(db: D1Database, opts: LoadPoolOptions = {}, waitUntil?: WaitUntil): Promise<Pool> {
	const sortDesc = opts.sortDesc ?? true;
	let snapshot = await loadPoolSnapshot(db, opts.limit);
	if (!snapshot || !snapshot.usable) {
		// Rebuild D1-side (worker CPU ~1ms), then re-read rows with the
		// caller's limit applied -- parsing only the first `limit` chunks
		// keeps the crawler's CPU proportional to the cap, not the pool.
		await rebuildPoolSnapshot(db);
		snapshot = await loadPoolSnapshot(db, opts.limit);
	}
	const stats = await overview(db, waitUntil);
	if (!snapshot) {
		return { ips: [], scanMode: stats.scanMode, stats, version: 0, snapshot: false };
	}

	let ips: IPRow[] = snapshot.rows;
	if (opts.family === 4) ips = ips.filter((r) => !r.ip.includes(":"));
	else if (opts.family === 6) ips = ips.filter((r) => r.ip.includes(":"));
	ips = sortIPRows(ips, opts.sortBy, sortDesc);

	return { ips, scanMode: stats.scanMode, stats, version: snapshot.version, snapshot: true };
}

// snapshotKnownGoodIPs returns every tracked IP for the scanner's
// failure-filter (GET /ingest) -- zero-parse on both paths: a usable
// snapshot is served by scanning the serialized payload for "ip" fields,
// and a stale one is rebuilt D1-side before the same scan. The scanner's
// 45m fetches are what keep the snapshot warm for crawler traffic.
export async function snapshotKnownGoodIPs(db: D1Database): Promise<string[]> {
	// Rebuild once the payload passes the refresh threshold (not the looser
	// serve threshold).
	let snap = await poolSnapshotPayload(db);
	if (!snap || !snap.usable || snap.ageMs >= SNAPSHOT_REFRESH_MS) {
		snap = (await rebuildPoolSnapshot(db)) ?? snap;
	}
	return snap ? extractIPs(snap.ipsJSON) : [];
}

export async function loadPoolChanges(
	db: D1Database,
	afterRevision: number,
	throughRevision: number,
	limit?: number,
	waitUntil?: WaitUntil,
): Promise<Pool> {
	const [known, stats] = await Promise.all([
		listKnownIPsChanged(db, afterRevision, throughRevision, limit),
		overview(db, waitUntil),
	]);
	return { ips: known.map(toIPRow), scanMode: stats.scanMode, stats, version: throughRevision, snapshot: false };
}
