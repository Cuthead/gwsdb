// Pages Function for GET / -- ports internal/web/server.go's handleHome +
// loadPool + templates/home.tmpl. Two branches, same split as the Go
// original:
//   - default (JS-capable) visitors get a static shell that fetches
//     /api/pool client-side (static/home.js, unchanged from the Go version)
//   - known bots/archivers (isCrawlerUA) and ?nojs=1 (home.tmpl's <noscript>
//     meta-refresh target, for JS-disabled browsers) get the full
//     server-rendered table instead, so a one-shot fetcher or an archived
//     snapshot never sees an empty shell.
import { buildInfoFromEnv, escapeHTML, formatTime, isCrawlerUA, pageShell } from "../src/html";
import { countryCode, decodeBest } from "../src/geo";
import { loadPool, sortIPRows, type IPRow } from "../src/pool";
import { poolVersion } from "../src/store";
import type { Env } from "../src/env";
import type { Stats } from "../src/types";

// CRAWLER_TABLE_CAP bounds the server-rendered table to the most recently
// reachable N IPs. Rendering all ~25k rows (parse 4.5MB of snapshot chunks +
// build 25k rows of HTML) cost 40-80ms of Worker CPU -- past the free tier's
// 10ms/invocation limit, so every crawler/nojs hit died as a script
// exception once the pool grew. The cap keeps parse+decode+sort+render
// proportional to N; the note under the table points at /api/pool for the
// full dataset. Family views show their members among the top N overall.
const CRAWLER_TABLE_CAP = 2000;

// sortColumns whitelists the nojs table's ?sort= values -- dbKey is what's
// passed through to loadPool (a listKnownIPs SQL column, or the literal
// "country" it special-cases for the client-side-only decode), defaultDesc
// mirrors static/home.js's data-sort-desc attributes so a first click on a
// header sorts the same direction whether JS is available or not.
// The default view (no ?sort=) is reachable IPs sorted by last RTT
// ascending, matching static/home.js's default sortState.
const DEFAULT_HOME_DESCRIPTION = "Live-updated list of known Google Web Server (GWS) IPs reachable from China, with PTR, country, and reachability status.";

const sortColumns: Record<string, { dbKey: string; label: string; defaultDesc: boolean }> = {
	ip: { dbKey: "ip", label: "IP Address", defaultDesc: false },
	ptr: { dbKey: "ptr", label: "PTR", defaultDesc: false },
	country: { dbKey: "country", label: "Country", defaultDesc: false },
	firstSeen: { dbKey: "first_seen", label: "First Seen", defaultDesc: true },
	lastSeen: { dbKey: "last_seen", label: "Last Reachable", defaultDesc: true },
	rtt: { dbKey: "rtt", label: "Last RTT", defaultDesc: false },
};
const sortColumnOrder: (keyof typeof sortColumns)[] = ["ip", "ptr", "country", "firstSeen", "lastSeen", "rtt"];

// withParams clones url with the given query params set (nojs=1 always
// forced on, so a no-JS reader's sort/filter clicks stay on the
// server-rendered branch instead of falling back to the JS shell), every
// other existing param preserved -- e.g. clicking "Country" keeps whatever
// family filter was already active.
function withParams(url: URL, overrides: Record<string, string | null>): string {
	const next = new URL(url.toString());
	next.searchParams.set("nojs", "1");
	for (const [k, v] of Object.entries(overrides)) {
		if (v === null) next.searchParams.delete(k);
		else next.searchParams.set(k, v);
	}
	return next.pathname + next.search;
}

function statusHTML(status: string): string {
	if (status === "Reachable") return `<font color="#008000" title="Reachable" aria-label="Reachable">&#x2713;</font>`;
	if (status === "Unreachable") return `<font color="#CC0000" title="Unreachable" aria-label="Unreachable">&#x2717;</font>`;
	return "";
}

function ptrCellHTML(ptrList: string[]): string {
	if (ptrList.length === 0) return "-";
	const links = ptrList
		.map((h) => `<a href="/query?ip=${encodeURIComponent(h)}">${escapeHTML(h)}</a>`)
		.join("<br>");
	return `<tt>${links}</tt>`;
}

function countryCellHTML(row: IPRow): string {
	const country = row.country ?? "";
	const code = row.countryCode ?? "";
	const img = code
		? `<img src="/static/flags/${encodeURIComponent(code)}.gif" alt="${escapeHTML(code)}" title="${escapeHTML(country)}" height="11"> `
		: "";
	return `${img}${escapeHTML(country) || "-"}`;
}

// familyFilterHTML renders the "All | IPv4 only | IPv6 only" links above the
// table -- home.js's familyInput <select> equivalent for readers without JS,
// preserving whatever sort is currently active.
function familyFilterHTML(url: URL, family: number | undefined): string {
	const option = (label: string, value: string | null, active: boolean) =>
		active ? `<b>${escapeHTML(label)}</b>` : `<a href="${escapeHTML(withParams(url, { family: value }))}">${escapeHTML(label)}</a>`;
	return `<p>Family: ${option("All", null, family === undefined)} | ${option("IPv4 only", "4", family === 4)} | ${option("IPv6 only", "6", family === 6)}</p>`;
}

// statusFilterHTML renders the "Reachable only | All" links -- home.js's
// status radio equivalent for readers without JS. Reachable-only is the
// default (no ?status= param); ?status=all also shows Unreachable and
// never-checked rows.
function statusFilterHTML(url: URL, statusAll: boolean): string {
	const option = (label: string, value: string | null, active: boolean) =>
		active ? `<b>${escapeHTML(label)}</b>` : `<a href="${escapeHTML(withParams(url, { status: value }))}">${escapeHTML(label)}</a>`;
	return `<p>Status: ${option("Reachable only", null, !statusAll)} | ${option("All", "all", statusAll)}</p>`;
}

// sortHeaderHTML renders the table's header row as plain links -- clicking
// a column cycles three states like bgp.he.net: default direction, flipped
// direction, then back to the default view by dropping the sort param
// (which is RTT-ascending, reachable-only -- not the raw pool order).
// No JS involved, so this is the no-JS equivalent of home.js's data-sort
// click handlers.
function sortHeaderHTML(url: URL, activeSort: string | undefined, activeDesc: boolean): string {
	const cells = sortColumnOrder
		.map((param) => {
			// sortColumns is keyed by every entry of sortColumnOrder (see its
			// definition just above), so this lookup always hits.
			const col = sortColumns[param]!;
			const isActive = activeSort === param;
			let href: string;
			if (!isActive) {
				href = withParams(url, { sort: param, desc: col.defaultDesc ? "1" : "0" });
			} else if (activeDesc === col.defaultDesc) {
				href = withParams(url, { sort: param, desc: activeDesc ? "0" : "1" });
			} else {
				href = withParams(url, { sort: null });
			}
			const arrow = isActive ? (activeDesc ? "&nbsp;&nbsp;&#8595;" : "&nbsp;&nbsp;&#8593;") : "&nbsp;&nbsp;&nbsp;";
			return `<th scope="col"><a href="${escapeHTML(href)}">${escapeHTML(col.label)}<span class="arrow">${arrow}</span></a></th>`;
		})
		.join("\n");
	return `<thead><tr>\n${cells}\n</tr></thead>`;
}

function renderFullTable(
	url: URL,
	ips: IPRow[],
	stats: Stats,
	scanMode: string,
	activeSort: string | undefined,
	activeDesc: boolean,
	family: number | undefined,
	statusAll: boolean,
	capped: boolean,
): string {
	const rows = ips
		.map(
			(row) => `<tr${row.status === "Unreachable" ? ` class="gwsdb-unreachable"` : ""}>
<td>${row.status === "Reachable" || row.status === "Unreachable" ? `<span class="gwsdb-row-status">${statusHTML(row.status)}</span>` : ""}<tt><a href="/query?ip=${encodeURIComponent(row.ip)}">${escapeHTML(row.ip)}</a></tt></td>
<td>${ptrCellHTML(row.ptrList)}</td>
<td>${countryCellHTML(row)}</td>
<td>${escapeHTML(row.firstSeen)}</td>
<td>${escapeHTML(row.lastSeen)}</td>
<td>${row.lastRttMs ? `${row.lastRttMs} ms` : "-"}</td>
</tr>`,
		)
		.join("\n");

	const table = ips.length
		? `<div class="gwsdb-scroll">
<table class="gwsdb-data gwsdb-pool">
${sortHeaderHTML(url, activeSort, activeDesc)}
<tbody>
${rows}
</tbody>
</table>
</div>`
		: `<p><i>No data yet. Please run a scan and import the results first.</i></p>`;

	const capNote = capped
		? `<p><i>Showing the ${ips.length} most recently reachable IPs — the server-rendered view is capped to keep this page renderable. The full live dataset is available via the <a href="/api/pool">JSON API</a> or the JavaScript view of this page.</i></p>`
		: "";

	return `<p>The table below lists tracked Google Web Server (GWS) IP addresses and their reachability status.</p>
${familyFilterHTML(url, family)}
${statusFilterHTML(url, statusAll)}
${table}
${capNote}
<hr>
<table border="0" cellpadding="2" cellspacing="0">
<tr><td colspan="2"><b>Statistics</b></td></tr>
<tr><td>Total Known IPs</td><td>${stats.totalKnownIPs}</td></tr>
<tr><td>Total Checks</td><td>${stats.totalChecks}</td></tr>
<tr><td>Last Check</td><td>${escapeHTML(formatTime(stats.lastCheckAt))}${scanMode ? ` (${escapeHTML(scanMode)})` : ""}</td></tr>
</table>`;
}

// jsShellBody is static except for the script URL's build revision (busts
// browser-cached bundles across deploys) -- otherwise identical on every
// request (matches home.tmpl's non-.Bot branch, which never touches
// IPs/Stats) -- the IP list is fetched client-side by static/home.js
// against /api/pool.
function jsShellBody(buildRevision: string): string {
	return `<p>The table below lists tracked Google Web Server (GWS) IP addresses and their reachability status.</p>

<noscript><p><i>This page needs JavaScript to fetch and render the IP list client-side. You should have been redirected automatically -- if not, <a href="/?nojs=1">click here for the full list</a>.</i></p></noscript>

<p id="poolStatus">Loading&hellip;</p>

<p>
<span id="visibleCount">0</span> / <span id="familyCount">0</span> match filter
</p>

<p class="gwsdb-filters">
<span class="gwsdb-search-filter">
<input type="text" id="searchInput" placeholder="Search IP, PTR or country" size="30">
<input type="button" id="clearButton" value="Clear">
</span>
</p>

<div class="gwsdb-family-tabs" role="group" aria-label="IP address family">
<input type="radio" id="family4" name="family" value="4" checked>
<label for="family4">IPv4</label>
<input type="radio" id="family6" name="family" value="6">
<label for="family6">IPv6</label>
</div>
<div class="gwsdb-family-tabs" role="group" aria-label="Reachability status">
<input type="radio" id="statusOk" name="status" value="reachable" checked>
<label for="statusOk">Reachable</label>
<input type="radio" id="statusAll" name="status" value="all">
<label for="statusAll">All</label>
</div>
<div class="gwsdb-scroll gwsdb-tab-panel gwsdb-hidden" id="ipTableWrap">
<table class="gwsdb-data gwsdb-pool" id="ipTable">
<thead><tr>
<th scope="col"><a href="#" data-sort="ip" data-sort-desc="0">IP Address<span class="arrow" data-col="ip">&nbsp;&nbsp;&nbsp;</span></a></th>
<th scope="col"><a href="#" data-sort="ptr" data-sort-desc="0">PTR<span class="arrow" data-col="ptr">&nbsp;&nbsp;&nbsp;</span></a></th>
<th scope="col"><a href="#" data-sort="country" data-sort-desc="0">Country<span class="arrow" data-col="country">&nbsp;&nbsp;&nbsp;</span></a></th>
<th scope="col"><a href="#" data-sort="firstSeen" data-sort-desc="1">First Seen<span class="arrow" data-col="firstSeen">&nbsp;&nbsp;&nbsp;</span></a></th>
<th scope="col"><a href="#" data-sort="lastSeen" data-sort-desc="1">Last Reachable<span class="arrow" data-col="lastSeen">&nbsp;&nbsp;&nbsp;</span></a></th>
<th scope="col"><a href="#" data-sort="rtt" data-sort-desc="0">Last RTT<span class="arrow" data-col="rtt">&nbsp;&nbsp;&nbsp;</span></a></th>
</tr></thead>
<tbody id="ipTableBody">
</tbody>
</table>
</div>
<p align="center" id="pagerWrap" class="gwsdb-pager gwsdb-hidden">
<button type="button" id="prevButton" class="gwsdb-pager-arrow">&lt;-</button>
<span id="pageInfo"></span>
<button type="button" id="nextButton" class="gwsdb-pager-arrow">-&gt;</button>
</p>
<script type="module" src="/static/home.js${buildRevision ? `?v=${buildRevision}` : ""}"></script>

<hr>
<table border="0" cellpadding="2" cellspacing="0">
<tr><td colspan="2"><b>Statistics</b></td></tr>
<tr><td>Total Known IPs</td><td id="totalKnownIPs">-</td></tr>
<tr><td>Total Checks</td><td id="totalChecks">-</td></tr>
<tr><td>Last Check</td><td id="lastCheck">-</td></tr>
</table>`;
}

const nojsRefresh = `<noscript><meta http-equiv="refresh" content="0;url=/?nojs=1"></noscript>`;

export const onRequestGet: PagesFunction<Env> = async (context) => {
	const url = new URL(context.request.url);
	const bot = isCrawlerUA(context.request.headers.get("User-Agent") ?? "") || url.searchParams.get("nojs") === "1";
	const build = buildInfoFromEnv(context.env.CF_PAGES_COMMIT_SHA);

	if (!bot) {
		const html = pageShell({ title: "Home", body: jsShellBody(build.revision), build, extraHead: nojsRefresh, description: DEFAULT_HOME_DESCRIPTION });
		return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } });
	}

	// Crawler/archiver and nojs=1 path: full server-rendered table, sortable
	// (?sort=/&desc=) and filterable by family (?family=4|6) and status
	// (?status=all) via plain links since there's no JS to do it client-side.
	// Defaults match the JS view: reachable IPs only, sorted by last RTT
	// ascending. Edge-cached per exact URL the same way api/pool.ts caches
	// /api/pool -- otherwise every bot hit (and every ?nojs=1, trivially
	// repeatable by anyone) pays a full D1 read.
	const sortParam = url.searchParams.get("sort");
	const hasSort = sortParam !== null && Object.prototype.hasOwnProperty.call(sortColumns, sortParam);
	// No ?sort= falls back to the RTT-ascending default, not natural order.
	const sortCol = sortColumns[hasSort ? sortParam! : "rtt"]!;
	const activeSort = hasSort ? sortParam! : "rtt";
	const descParam = url.searchParams.get("desc");
	const activeDesc = descParam !== null ? descParam === "1" : sortCol.defaultDesc;
	const familyParam = url.searchParams.get("family");
	const family = familyParam === "4" ? 4 : familyParam === "6" ? 6 : undefined;
	const statusAll = url.searchParams.get("status") === "all";

	const version = await poolVersion(context.env.DB);
	const cache = caches.default;
	const cacheURL = new URL(url.toString());
	cacheURL.searchParams.set("v", String(version));
	const cacheKey = new Request(cacheURL.toString(), context.request);

	const cached = await cache.match(cacheKey);
	if (cached) {
		const resp = new Response(cached.body, cached);
		resp.headers.set("Cache-Control", "no-store");
		return resp;
	}

	// Rows arrive in the snapshot's natural order (last_seen DESC), capped
	// to CRAWLER_TABLE_CAP, without country/countryCode -- decode those for
	// the rows actually rendered (the JS view does the same client-side),
	// then apply the status filter and the requested sort over the
	// enriched subset.
	const { ips: naturalRows, scanMode, stats } = await loadPool(
		context.env.DB,
		{ family, limit: CRAWLER_TABLE_CAP },
		context.waitUntil,
	);
	const capped = naturalRows.length >= CRAWLER_TABLE_CAP;
	for (const row of naturalRows) {
		if (row.ptrList.length > 0) {
			const loc = decodeBest(row.ptrList);
			row.country = loc.country;
			row.countryCode = countryCode(loc.country);
		}
	}
	const visibleRows = statusAll ? naturalRows : naturalRows.filter((r) => r.status === "Reachable");
	const ips = sortIPRows(visibleRows, sortCol.dbKey, activeDesc);
	const html = pageShell({
		title: "Home",
		body: renderFullTable(url, ips, stats, scanMode, activeSort, activeDesc, family, statusAll, capped),
		build,
		description: DEFAULT_HOME_DESCRIPTION,
	});
	const response = new Response(html, {
		headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=86400" },
	});
	context.waitUntil(cache.put(cacheKey, response.clone()));
	response.headers.set("Cache-Control", "no-store");
	return response;
};
