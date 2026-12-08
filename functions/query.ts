// Pages Function for GET /query -- ports internal/web/server.go's
// handleQuery/lookup/lookupHostname/resolveHostnameForm/statusForIP/
// reachabilityStatus/reasonLabel/describeProbe + templates/query.tmpl.
import { lookupGoogleASN, resolveAndCacheHost, resolveAndCachePTR, isGoogleASN } from "../src/dnsCache";
import { checkRateLimit } from "../src/store";
import { decode, decodeBest, isHostname, siblingHostname } from "../src/geo";
import { buildInfoFromEnv, escapeHTML, formatTime, pageShell } from "../src/html";
import { isIPAddress, normalizeIPAddress } from "../src/ipAddr";
import { clientCountry } from "../src/request";
import { getHost, getPTR, ipStatusFor } from "../src/store";
import type { ASNInfo } from "../src/asn";
import type { Env } from "../src/env";
import type { IPStatus } from "../src/types";

const PTR_TIMEOUT_MS = 3000;
const ASN_TIMEOUT_MS = 3000;
const QUERY_RATE_LIMIT_PER_HOUR = 100;
const QUERY_RATE_LIMIT_MESSAGE = "Too many queries from your network; please try again later";

function reachabilityStatus(st: IPStatus | null): string {
	if (!st || !st.hasCheck) return "-";
	return st.lastCheckOk ? "Reachable" : "Unreachable";
}

interface AddrStatus {
	addr: string;
	status: string;
}

interface HostnameForm {
	hostname: string;
	ipv4: AddrStatus[];
	ipv6: AddrStatus[];
	// failed marks a forward lookup that errored out, so the address columns
	// read as "lookup failed" rather than a definitive "none".
	failed: boolean;
}

interface QueryData {
	query: string;
	submitted: boolean;
	error: string;
	ptrHostnames: string[];
	// ptrFailed distinguishes "the PTR lookup itself errored out" from the
	// ptrHostnames-empty "this IP definitively has no PTR record" case, so
	// the page can say which.
	ptrFailed: boolean;
	matched: boolean;
	airportCode: string;
	city: string;
	country: string;
	hasHistory: boolean;
	status: string;
	firstSeen: string;
	lastSeen: string;
	timesSeen: number;
	lastRttMs: number;
	queryIsHostname: boolean;
	hostnameForms: HostnameForm[];
	canProbe: boolean;
}

function emptyData(query: string): QueryData {
	return {
		query,
		submitted: false,
		error: "",
		ptrHostnames: [],
		ptrFailed: false,
		matched: false,
		airportCode: "",
		city: "",
		country: "",
		hasHistory: false,
		status: "",
		firstSeen: "",
		lastSeen: "",
		timesSeen: 0,
		lastRttMs: 0,
		queryIsHostname: false,
		hostnameForms: [],
		canProbe: false,
	};
}

async function statusForIP(db: D1Database, ip: string): Promise<string> {
	return reachabilityStatus(await ipStatusFor(db, ip));
}

// resolveHostnameForm resolves one hostname's A/AAAA records. A failed
// forward lookup yields an empty (failed=true) form rather than throwing:
// lookupHostnameQuery resolves both a hostname and its sibling, and one
// side's SERVFAIL shouldn't discard the other side's good answer.
async function resolveHostnameForm(db: D1Database, hostname: string, dohUrl: string): Promise<HostnameForm> {
	const form: HostnameForm = { hostname, ipv4: [], ipv6: [], failed: false };
	let ipv4: string[] = [];
	let ipv6: string[] = [];
	try {
		const cached = await getHost(db, hostname);
		({ ipv4, ipv6 } = cached ?? (await resolveAndCacheHost(db, hostname, PTR_TIMEOUT_MS, dohUrl)));
	} catch (err) {
		console.warn(`query: host lookup ${hostname}:`, err);
		form.failed = true;
		return form;
	}
	for (const addr of ipv4) form.ipv4.push({ addr, status: await statusForIP(db, addr) });
	for (const rawAddr of ipv6) {
		const addr = normalizeIPAddress(rawAddr) ?? rawAddr;
		form.ipv6.push({ addr, status: await statusForIP(db, addr) });
	}
	return form;
}

async function lookupHostnameQuery(db: D1Database, hostname: string, dohUrl: string, data: QueryData): Promise<void> {
	const loc = decode(hostname);
	data.matched = loc.matched;
	data.airportCode = loc.airportCode;
	data.city = loc.city;
	data.country = loc.country;

	data.hostnameForms.push(await resolveHostnameForm(db, hostname, dohUrl));
	const sibling = siblingHostname(hostname);
	if (sibling) data.hostnameForms.push(await resolveHostnameForm(db, sibling, dohUrl));
}

async function lookupIPQuery(db: D1Database, ip: string, dohUrl: string, data: QueryData, st: IPStatus | null): Promise<void> {
	// A PTR lookup failure is non-fatal: it costs one row of the result,
	// while the reachability overview/check history/reports below it are all
	// independent of it. Large parts of Google's reverse space (notably the
	// GCP /31s) are delegated to authorities that answer REFUSED, which
	// queryDoH surfaces as a thrown SERVFAIL -- letting that propagate would
	// 500 the whole page over a cosmetic row.
	let hostnames: string[] = [];
	let ok = false;
	try {
		const cached = await getPTR(db, ip);
		({ hostnames, ok } = cached
			? { hostnames: cached.ptrHostnames, ok: cached.lookupOk }
			: await resolveAndCachePTR(db, ip, PTR_TIMEOUT_MS, dohUrl));
	} catch (err) {
		console.warn(`query: PTR lookup ${ip}:`, err);
		data.ptrFailed = true;
	}

	if (ok) {
		data.ptrHostnames = hostnames;
		const loc = decodeBest(hostnames);
		data.matched = loc.matched;
		data.airportCode = loc.airportCode;
		data.city = loc.city;
		data.country = loc.country;
	}

	if (st === null) st = await ipStatusFor(db, ip);
	if (st) {
		data.hasHistory = true;
		data.firstSeen = formatTime(st.firstSeen);
		data.lastSeen = formatTime(st.lastSeen);
		data.timesSeen = st.timesSeen;
		data.lastRttMs = st.lastRttMs;
	}
	data.status = reachabilityStatus(st);
}

// queryDescription summarizes the lookup result for the page's og:description,
// so a shared link previews the specific IP/hostname's reachability and
// estimated location instead of the generic query-page blurb.
function queryDescription(data: QueryData): string {
	if (!data.submitted) return "Look up whether an IP address or 1e100.net hostname belongs to a Google Web Server reachable from China.";
	if (data.error) return `${data.query}: ${data.error}.`;

	const location = data.matched ? (data.city ? `${data.city}, ${data.country}` : data.country) : "";
	if (data.queryIsHostname) {
		return location ? `${data.query}: 1e100.net hostname, estimated location ${location}.` : `${data.query}: 1e100.net hostname.`;
	}

	const parts = [`${data.query}: ${data.hasHistory ? data.status : "no scan history"}`];
	if (location) parts.push(`estimated location ${location}`);
	return `${parts.join(", ")}.`;
}

function statusHTML(status: string, reachableLabel: string, unreachableLabel: string): string {
	if (status === "Reachable") return `<font color="#008000">&#x2713; ${reachableLabel}</font>`;
	if (status === "Unreachable") return `<font color="#CC0000">&#x2717; ${unreachableLabel}</font>`;
	return "-";
}

function renderHostnameBranch(data: QueryData): string {
	const rows = data.hostnameForms
		.map((form) => {
			const addrCol = (addrs: AddrStatus[]) =>
				addrs.length
					? addrs
							.map(
								(a) =>
									`<tt><a href="/query?ip=${encodeURIComponent(a.addr)}">${escapeHTML(a.addr)}</a></tt> ${statusHTML(a.status, "", "")}<br>`,
							)
							.join("")
					: form.failed
						? "<i>lookup failed</i>"
						: "<i>none</i>";
			return `<tr>
<td><tt><a href="/query?ip=${encodeURIComponent(form.hostname)}">${escapeHTML(form.hostname)}</a></tt></td>
<td>${addrCol(form.ipv4)}</td>
<td>${addrCol(form.ipv6)}</td>
</tr>`;
		})
		.join("\n");

	const locationRows = data.matched
		? `<tr>
<td>Airport Code</td>
<td colspan="2"><tt>${escapeHTML(data.airportCode)}</tt></td>
</tr>
<tr>
<td>Estimated Location</td>
<td colspan="2">${data.country ? (data.city ? `${escapeHTML(data.city)}, ${escapeHTML(data.country)}` : escapeHTML(data.country)) : "<i>Airport code not in database, cannot estimate</i>"}</td>
</tr>`
		: `<tr>
<td colspan="3"><i>This does not match the known 1e100.net naming convention, cannot estimate a location</i></td>
</tr>`;

	return `<div class="gwsdb-scroll">
<table class="gwsdb-data">
<thead>
<tr><th colspan="3">Query Result: ${escapeHTML(data.query)}</th></tr>
<tr><th scope="col">Hostname</th><th scope="col">A (IPv4)</th><th scope="col">AAAA (IPv6)</th></tr>
</thead>
<tbody>
${rows}
${locationRows}
</tbody>
</table>
</div>`;
}

function renderIPBranch(data: QueryData, buildRevision: string): string {
	const ptrCell = data.ptrHostnames.length
		? `<tt>${data.ptrHostnames.map((h) => `<a href="/query?ip=${encodeURIComponent(h)}">${escapeHTML(h)}</a>`).join("<br>")}</tt>`
		: data.ptrFailed
			? `<i>(PTR lookup failed -- the reverse zone for this address did not answer)</i>`
			: "<i>(no PTR record)</i>";

	const locationRows = data.matched
		? `<tr>
<td>Airport Code</td>
<td><tt>${escapeHTML(data.airportCode)}</tt></td>
</tr>
<tr>
<td>Estimated Location</td>
<td>${data.country ? (data.city ? `${escapeHTML(data.city)}, ${escapeHTML(data.country)}` : escapeHTML(data.country)) : "<i>Airport code not in database, cannot estimate</i>"}</td>
</tr>`
		: data.ptrHostnames.length
			? `<tr>
<td>Estimated Location</td>
<td><i>This PTR does not match the known 1e100.net naming convention, cannot parse</i></td>
</tr>`
			: "";

	const overview = data.hasHistory
		? `<tr><th colspan="2">Reachability Overview</th></tr>
<tr><td>Current Status</td><td>${statusHTML(data.status, "Reachable", "Unreachable")}</td></tr>
<tr><td>First Seen</td><td>${escapeHTML(data.firstSeen)}</td></tr>
<tr><td>Last Reachable</td><td>${escapeHTML(data.lastSeen)}</td></tr>
<tr><td>Total Times Seen</td><td>${data.timesSeen}</td></tr>
<tr><td>Last RTT</td><td>${data.lastRttMs ? `${data.lastRttMs} ms` : "-"}</td></tr>`
		: `<tr><td colspan="2"><i>This IP is not in the known scan results (it may not have been scanned, or was never found reachable)</i></td></tr>`;

	// History lives only for IPs the scanner has actually recorded -- an IP
	// outside ip_pool has no ip_checks rows (failures are only kept for
	// known-good IPs), so the section and its fetch would be pure noise.
	const checksTable = data.hasHistory
		? `<p></p>
<div id="historySection" data-ip="${escapeHTML(data.query)}">
<noscript><p><i>JavaScript is required to load check history.</i></p></noscript>
<p id="historyStatus">Loading check history&hellip;</p>
<div class="gwsdb-scroll gwsdb-hidden" id="historyTableWrap">
<table class="gwsdb-data" id="historyTable">
<thead>
<tr><th colspan="4">Check History (<span id="historyCount">0</span> checks, newest first)</th></tr>
<tr><th scope="col">Time</th><th scope="col">Result</th><th scope="col">Reason</th><th scope="col">RTT</th></tr>
</thead>
<tbody id="historyTableBody"></tbody>
</table>
</div>
<p align="center" id="historyPager" class="gwsdb-pager gwsdb-hidden">
<button type="button" id="historyPrev" class="gwsdb-pager-arrow">&lt;-</button>
<span id="historyPageInfo"></span>
<button type="button" id="historyNext" class="gwsdb-pager-arrow">-&gt;</button>
</p>
</div>`
		: "";

	const probeCell = data.canProbe
		? `<button type="button" id="probeBtn" data-ip="${escapeHTML(data.query)}">立即检测</button> <span id="probeStatus"></span>`
		: `<font color="#666666">仅中国大陆IP可即时检测</font>`;

	return `<div class="gwsdb-scroll">
<table class="gwsdb-data">
<thead><tr><th colspan="2">Query Result: ${escapeHTML(data.query)}</th></tr></thead>
<tbody>
<tr>
<td width="30%">PTR Record</td>
<td>${ptrCell}</td>
</tr>
${locationRows}
${overview}
</tbody>
</table>
</div>
${checksTable}

<p></p>
<div class="gwsdb-scroll">
<table class="gwsdb-data">
<thead><tr><th>即时检测</th></tr></thead>
<tbody>
<tr>
<td>
${probeCell}
</td>
</tr>
</tbody>
</table>
</div>
<script src="/static/query.js${buildRevision ? `?v=${buildRevision}` : ""}"></script>`;
}

function renderQueryBody(data: QueryData, buildRevision: string): string {
	const form = `<p>Enter an IP address within a Google ASN to look up its PTR record, or a 1e100.net hostname to look up its A/AAAA records, and estimate its geographic location.</p>

<form method="GET" action="/query">
<table border="0" cellpadding="4" cellspacing="0">
<tr>
<td>IP or 1e100.net Hostname</td>
<td><input type="text" name="ip" size="28" value="${escapeHTML(data.query)}"></td>
<td><input type="submit" value="Query"></td>
</tr>
</table>
</form>`;

	let result = "";
	if (data.submitted) {
		if (data.error) {
			result = `<hr>\n<p><font color="#CC0000">${escapeHTML(data.error)}</font></p>`;
		} else if (data.queryIsHostname) {
			result = `<hr>\n${renderHostnameBranch(data)}`;
		} else {
			result = `<hr>\n${renderIPBranch(data, buildRevision)}`;
		}
	}

	return `${form}
${result}

<hr>
<p><font size="-2" color="#666666">
Location estimates are based on the <a href="https://github.com/lennylxx/ipv6-hosts/wiki/1e100.net">1e100.net PTR naming convention</a> (a community-maintained, unofficial document, for reference only).
</font></p>`;
}

export const onRequestGet: PagesFunction<Env> = async (context) => {
	const url = new URL(context.request.url);
	let q = (url.searchParams.get("ip") ?? "").trim();
	if (isIPAddress(q)) {
		const normalized = normalizeIPAddress(q)!;
		if (normalized !== q) {
			url.searchParams.set("ip", normalized);
			return Response.redirect(url.toString(), 308);
		}
		q = normalized;
	}
	const data = emptyData(q);
	data.canProbe = clientCountry(context.request) === "CN";
	const dohUrl = context.env.DOH_JSON_URL;

	// Hourly rate limit on submitted lookups. The live DNS lookups behind
	// each query rewrite ptr_cache/host_cache/ip_pool rows (cache refills
	// only write when someone reads, but nothing bounded the readers -- one
	// enumeration crawl over the known pool rewrote ~25k rows in four hours;
	// see migration 0019). 100/hour is invisible to a human and caps a
	// crawler at ~2.4k lookups/day. Fails open on a D1 error: a limiter
	// outage shouldn't take the page down, and the worst case is a cache
	// refill burst. Garbage input isn't counted -- it never reaches DNS.
	const underQueryRateLimit = async (): Promise<boolean> => {
		const cip = context.request.headers.get("CF-Connecting-IP") ?? "";
		if (!cip) return true;
		try {
			return await checkRateLimit(context.env.DB, "query", cip, QUERY_RATE_LIMIT_PER_HOUR, 3_600_000);
		} catch (err) {
			console.warn("query: rate limit check:", err);
			return true;
		}
	};

	if (q === "") {
		// not submitted; render the empty form
	} else if (isIPAddress(q)) {
		data.submitted = true;
		if (!(await underQueryRateLimit())) {
			data.error = QUERY_RATE_LIMIT_MESSAGE;
		} else {
			// Pool members skip the Cymru ASN gate: every ip_pool row is
			// Google space by construction (discovered by probing gscan's
			// curated Google CIDR ranges, or ASN-gated on-demand probes),
			// and their PTR/history is already published on the home page.
			// This turns the most common query-page visitor (following a
			// home-page link, or a crawler enumerating the pool) from a
			// ~138-row longest-prefix scan of asn_cache into a 1-row
			// primary-key read. Non-pool IPs keep the full gate: the ASN
			// check is this page's proof that arbitrary IPs aren't Google,
			// so a failed lookup can't fail open (it would show scan
			// history for arbitrary non-Google IPs) and shouldn't fail
			// closed under the flat "not a Google ASN" message either --
			// that asserts something we didn't establish. Report the
			// transient failure as itself instead.
			const st = await ipStatusFor(context.env.DB, q);
			if (st) {
				await lookupIPQuery(context.env.DB, q, dohUrl, data, st);
			} else {
				let asn: { info: ASNInfo; ok: boolean } | null = null;
				try {
					asn = await lookupGoogleASN(context.env.DB, q, ASN_TIMEOUT_MS, dohUrl);
				} catch (err) {
					console.warn(`query: ASN lookup ${q}:`, err);
					data.error = "Could not verify this IP's ASN right now (the lookup failed); please try again";
				}
				if (asn) {
					if (!asn.ok || !isGoogleASN(asn.info)) {
						data.error = "This IP does not belong to a Google ASN";
					} else {
						await lookupIPQuery(context.env.DB, q, dohUrl, data, null);
					}
				}
			}
		}
	} else if (isHostname(q)) {
		data.submitted = true;
		data.queryIsHostname = true;
		if (!(await underQueryRateLimit())) {
			data.error = QUERY_RATE_LIMIT_MESSAGE;
		} else {
			// No catch needed here: resolveHostnameForm absorbs each hostname's
			// own lookup failure, and nothing else on this path does DNS.
			await lookupHostnameQuery(context.env.DB, q, dohUrl, data);
		}
	} else {
		data.submitted = true;
		data.error = "Not a valid IP address or 1e100.net hostname";
	}

	const build = buildInfoFromEnv(context.env.CF_PAGES_COMMIT_SHA);
	const html = pageShell({
		title: "Query",
		body: renderQueryBody(data, build.revision),
		build,
		description: queryDescription(data),
	});
	return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } });
};
