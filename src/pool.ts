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
import { listKnownIPsJSON, listKnownIPsChanged, overview, poolVersion } from "./store";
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
	// version is the pool revision the rows reflect: the snapshot's own
	// version when snapshot is true, otherwise 0 and the caller manages
	// the live version itself (read before, re-checked after the load).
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
const SNAPSHOT_MAX_AGE_MS = 140 * 60 * 1000;

// SNAPSHOT_REFRESH_MS is the (tighter) staleness bound the scanner's
// known-good fetch uses to decide whether to rebuild the snapshot while
// serving from it. A rebuild now costs ~76k rows read (the pool grew, and
// the ptr_cache join doubles the scan), so at the 45m fetch cadence a 40m
// threshold meant 32 rebuilds/day = 2.4M rows read/day — over the read
// budget alone. 130m refreshes every ~3rd fetch (~11/day, ~0.85M/day) and
// crawler/nojs pages see at most ~2h-stale data; JS clients are unaffected
// — their incremental sync reads live rows via /api/pool/changes.
const SNAPSHOT_REFRESH_MS = 130 * 60 * 1000;

// SNAPSHOT_CHUNK_BYTES targets ~60KB per chunk: comfortably under D1's
// ~100KB SQL statement limit (chunk + JSON overhead + bound params) while
// keeping a ~24k-row payload at ~85 chunks, so a serve reads ~85 rows and
// a rebuild's DELETE + ~85 INSERTs stay well inside one db.batch().
const SNAPSHOT_CHUNK_BYTES = 60_000;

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

	const inner: string[] = [];
	for (const p of parts) inner.push(p.payload.slice(1, -1));
	const ipsJSON = `[${inner.join(",")}]`;

	let count = 0;
	for (let pos = ipsJSON.indexOf('"ip":'); pos !== -1; pos = ipsJSON.indexOf('"ip":', pos + 5)) count++;

	const ageMs = Date.now() - new Date(parts[0]!.generated_at).getTime();
	return { version: maxVersion, ageMs, usable: ageMs < SNAPSHOT_MAX_AGE_MS, ipsJSON, count };
}

// chunkJSONRows slices a serialized IPRow array (as produced by
// listKnownIPsJSON / stored in pool_snapshot) into chunk payloads of at
// most ~maxBytes, cutting only at row boundaries so every chunk stays
// valid JSON. Rows are a couple hundred bytes, so a forward boundary is
// always found within one row's length of the cap.
function chunkJSONRows(ipsJSON: string, maxBytes: number): string[] {
	if (ipsJSON.length <= 2) return ["[]"];
	const chunks: string[] = [];
	let start = 1; // skip the leading '['
	while (start < ipsJSON.length - 1) {
		let end = start + maxBytes;
		if (end >= ipsJSON.length - 1) {
			end = ipsJSON.length - 1; // drop the trailing ']'
		} else {
			const boundary = ipsJSON.indexOf("},{", end);
			end = boundary === -1 ? ipsJSON.length - 1 : boundary + 1;
		}
		chunks.push(`[${ipsJSON.slice(start, end)}]`);
		start = end + 1; // skip the ','
	}
	return chunks;
}

// refreshPoolSnapshot writes an already-serialized payload as the new
// snapshot. All slicing and binding, no parsing -- the whole write phase
// is a few ms of Worker CPU. db.batch() makes the DELETE+INSERTs atomic,
// so a concurrent serve never assembles a mixed-version payload.
async function refreshPoolSnapshot(db: D1Database, ipsJSON: string, version: number): Promise<void> {
	const generatedAt = new Date().toISOString();
	const statements = [
		db.prepare(`DELETE FROM pool_snapshot`),
		...chunkJSONRows(ipsJSON, SNAPSHOT_CHUNK_BYTES).map((payload, id) =>
			db
				.prepare(`INSERT INTO pool_snapshot (id, version, generated_at, payload) VALUES (?, ?, ?, ?)`)
				.bind(id, version, generatedAt, payload),
		),
	];
	await db.batch(statements);
}

// countIPRows counts rows in a serialized array by scanning for the
// always-first "ip": key -- cheaper than a parse when only the count is
// needed (the /api/pool fast path).
export function countIPRows(ipsJSON: string): number {
	let count = 0;
	for (let pos = ipsJSON.indexOf('"ip":'); pos !== -1; pos = ipsJSON.indexOf('"ip":', pos + 5)) count++;
	return count;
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

// rebuildPoolSnapshot refreshes the snapshot and returns the serialized
// payload plus the version it was read at. Callers pass the live version
// they read before the query when they have one (api/pool re-checks it
// after); otherwise it is read here. The whole rebuild -- D1-side
// serialization (listKnownIPsJSON), string slicing, one atomic batch -- is
// a few ms of Worker CPU, so unlike the pre-serialization design it cannot
// be CPU-killed mid-write: the snapshot always lands on the first attempt.
// Callers that then PARSE the payload to serve their own response may
// still die past the CPU wall, but the write has already committed and the
// next request serves the fresh snapshot on the zero-parse path.
export async function rebuildPoolSnapshot(db: D1Database, version?: number): Promise<{ ipsJSON: string; version: number }> {
	if (refreshInFlight) {
		await refreshInFlight.catch(() => {});
		// Someone else's rebuild may have landed; serve whatever is now
		// current (age check is irrelevant here -- the caller was going to
		// rebuild anyway, and a just-written snapshot is as good as it gets).
		const snap = await poolSnapshotPayload(db);
		if (snap) return { ipsJSON: snap.ipsJSON, version: snap.version };
	}
	const ipsJSON = await listKnownIPsJSON(db);
	const ver = version ?? (await poolVersion(db));
	const task = refreshPoolSnapshot(db, ipsJSON, ver).catch((err: unknown) =>
		console.error("pool: snapshot refresh:", err),
	);
	refreshInFlight = task;
	try {
		await task;
	} finally {
		refreshInFlight = null;
	}
	return { ipsJSON, version: ver };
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

export async function loadPool(db: D1Database, opts: LoadPoolOptions = {}): Promise<Pool> {
	const sortDesc = opts.sortDesc ?? true;
	const snapshot = await loadPoolSnapshot(db, opts.limit);
	const [stats, pool] = await Promise.all([
		overview(db),
		snapshot && snapshot.usable
			? Promise.resolve({ rows: snapshot.rows, version: snapshot.version, snapshot: true as const })
			: // Row-needing rebuild callers (crawler renders, ?family= requests)
				// parse the freshly built payload; that parse may still cross
				// the CPU wall, but rebuildPoolSnapshot has already committed
				// the snapshot write by then, so the next request fast-paths.
				rebuildPoolSnapshot(db).then((r) => ({
					rows: JSON.parse(r.ipsJSON) as IPRow[],
					version: r.version,
					snapshot: false as const,
				})),
	]);

	let ips: IPRow[] = pool.rows;
	// The rebuild path ignores loadPoolSnapshot's limit (it assembles from a
	// live query), so apply the cap here too -- rebuild rows come back in the
	// same natural order (last_seen DESC).
	if (opts.limit && !pool.snapshot) ips = ips.slice(0, opts.limit);
	if (opts.family === 4) ips = ips.filter((r) => !r.ip.includes(":"));
	else if (opts.family === 6) ips = ips.filter((r) => r.ip.includes(":"));
	ips = sortIPRows(ips, opts.sortBy, sortDesc);

	return { ips, scanMode: stats.scanMode, stats, version: pool.snapshot ? pool.version : 0, snapshot: pool.snapshot };
}

// snapshotKnownGoodIPs returns every tracked IP for the scanner's
// failure-filter (GET /ingest) -- zero-parse on both paths: a usable
// snapshot is served by scanning the serialized payload for "ip" fields,
// and a stale one is rebuilt from listKnownIPsJSON (D1-side serialization)
// before the same scan. The scanner's hourly fetch doubles as the
// snapshot's background refresher.
export async function snapshotKnownGoodIPs(db: D1Database): Promise<string[]> {
	// Rebuild once the payload passes the refresh threshold (not the looser
	// serve threshold) -- the scanner's 45m fetches are what keep the
	// snapshot warm for crawler traffic.
	const snap = await poolSnapshotPayload(db);
	if (snap && snap.usable && snap.ageMs < SNAPSHOT_REFRESH_MS) return extractIPs(snap.ipsJSON);
	const built = await rebuildPoolSnapshot(db);
	return extractIPs(built.ipsJSON);
}

export async function loadPoolChanges(
	db: D1Database,
	afterRevision: number,
	throughRevision: number,
	limit?: number,
): Promise<Pool> {
	const [known, stats] = await Promise.all([
		listKnownIPsChanged(db, afterRevision, throughRevision, limit),
		overview(db),
	]);
	return { ips: known.map(toIPRow), scanMode: stats.scanMode, stats, version: throughRevision, snapshot: false };
}
