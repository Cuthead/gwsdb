// Pages Function for GET /api/pool -- ports internal/web/server.go's
// handleAPIPool. Search, sort, filter, and pagination are normally handled
// client-side by static/home.js over this payload; ?family=4|6 restricts
// the payload for scanner rechecks. It supplies the initial IndexedDB snapshot;
// later visits merge /api/pool/changes responses.
//
// Rows come from loadPool's chunked pool_snapshot when one is fresh
// (~85 rows read); a stale/missing snapshot pays one live full render and
// rewrites the snapshot. The response's version is the revision the rows
// actually reflect -- the snapshot's own version when served from cache
// (so a first-visit client's delta cursor matches its rows exactly), or
// the live version read before a rebuild and re-checked after (503 on
// movement, same protocol as before).
//
// Unfiltered requests (home.js's first-visit fetch and the scanner's full
// fetches) take a zero-parse fast path: the snapshot chunks are already
// serialized JSON in exactly the response's row shape, so the body is
// assembled by string concatenation. Parsing 25k rows (~4.5MB) and
// re-stringifying them cost 40-80ms of Worker CPU per serve and blew the
// free tier's 10ms/invocation limit 100+ times/day once the pool grew
// past ~20k rows; concatenation keeps a serve at ~2-5ms.
import { formatTime } from "../../src/html";
import { loadPool, poolSnapshotPayload, rebuildPoolSnapshot } from "../../src/pool";
import { overview, poolVersion } from "../../src/store";
import type { Env } from "../../src/env";

// The entry version is baked into the cache key (not just the response
// body) so this edge cache and the browser's IndexedDB snapshot use the
// same revision signal. Populated lazily per colo -- the first request
// after a version bump in each colo still pays the snapshot read, every
// later request in that colo hits the edge cache instead.
export const onRequestGet: PagesFunction<Env> = async (context) => {
	const familyParam = new URL(context.request.url).searchParams.get("family");
	const family = familyParam === "4" || familyParam === "6" ? Number(familyParam) : undefined;
	const version = await poolVersion(context.env.DB);

	const cache = caches.default;
	const cacheURL = new URL(context.request.url);
	// schema 5: schema 4's brief window (the 00:22Z deploy) cached
	// string-encoded ips bodies at several colos before the shape guard
	// landed; the bump drops those cache entries with the old key.
	cacheURL.searchParams.set("schema", "5");
	cacheURL.searchParams.set("v", String(version));
	const cacheKey = new Request(cacheURL.toString(), context.request);

	// cache.match/put need Cache-Control: public + max-age to actually store
	// the entry, but that same header on the response we hand back to the
	// browser would let fetch()'s own HTTP cache keep it under the literal
	// (unversioned) /api/pool URL -- silently serving stale data past a
	// version bump, bypassing home.js's version check entirely. So the
	// header is only ever set on the copy that goes into cache.put; what
	// reaches the client (hit or miss) is always no-store.
	const cached = await cache.match(cacheKey);
	if (cached) {
		const resp = new Response(cached.body, cached);
		resp.headers.set("Cache-Control", "no-store");
		return resp;
	}

	if (family === undefined) {
		// Zero-parse serve. A stale/missing snapshot is rebuilt D1-side
		// (writePoolSnapshotD1: SQLite chunks and serializes; the worker
		// binds ~50 bytes), so both the write and this response stay under
		// the CPU wall -- no parse anywhere.
		let snap = await poolSnapshotPayload(context.env.DB);
		if (!snap || !snap.usable) {
			snap = (await rebuildPoolSnapshot(context.env.DB)) ?? snap;
		}
		if (!snap) {
			return Response.json({ error: "pool snapshot unavailable" }, { status: 503, headers: { "Cache-Control": "no-store" } });
		}
		const stats = await overview(context.env.DB, context.waitUntil);
		const body = `{"version":${snap.version},"ips":${snap.ipsJSON},"count":${snap.count},"scanMode":${JSON.stringify(
			stats.scanMode,
		)},"totalKnownIPs":${stats.totalKnownIPs},"totalChecks":${stats.totalChecks},"lastCheckAt":${JSON.stringify(
			formatTime(stats.lastCheckAt),
		)}}`;
		const response = new Response(body, {
			headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=86400" },
		});
		context.waitUntil(cache.put(cacheKey, response.clone()));
		response.headers.set("Cache-Control", "no-store");
		return response;
	}

	// Filtered (?family=) path: rows come from the snapshot (rebuilt
	// D1-side if it was stale), so the response's version is the snapshot's
	// own version -- the version re-check/503 of the pre-snapshot live
	// renders no longer applies.
	const { ips, scanMode, stats, version: rowsVersion } = await loadPool(
		context.env.DB,
		{ family },
		context.waitUntil,
	);

	// Snapshot rows no longer carry country/countryCode (home.js decodes
	// them client-side from ptrList -- see geo.js -- so shipping the
	// server's precomputed copy was just redundant bytes); this is the
	// exact shape the fast path concatenates, keeping both paths
	// byte-identical.
	const apiIPs = ips;

	const body = {
		version: rowsVersion,
		ips: apiIPs,
		count: apiIPs.length,
		scanMode,
		totalKnownIPs: stats.totalKnownIPs,
		totalChecks: stats.totalChecks,
		lastCheckAt: formatTime(stats.lastCheckAt),
	};
	// max-age just bounds how long this colo holds the entry -- correctness
	// doesn't depend on it, since a version bump already changes cacheKey.
	const response = Response.json(body, { headers: { "Cache-Control": "public, max-age=86400" } });
	context.waitUntil(cache.put(cacheKey, response.clone()));
	response.headers.set("Cache-Control", "no-store");
	return response;
};
