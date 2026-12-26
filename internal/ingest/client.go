package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/cuthead/gwsdb/internal/store"
)

// FetchKnownGood asks the Cloudflare-hosted API for every IP in the tracked
// pool, so FilterChecks can gate this run's failures without a DB round
// trip per distinct failing IP. Bearer-authed with the same token the
// scanner uses for /ingest.
func FetchKnownGood(ctx context.Context, apiBase, token string) (map[string]bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"/ingest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("GET /ingest: %s: %s", resp.Status, body)
	}

	var out struct {
		IPs []string `json:"ips"`
	}
	decodeErr := json.NewDecoder(resp.Body).Decode(&out)
	_, _ = io.Copy(io.Discard, resp.Body)
	if decodeErr != nil {
		return nil, fmt.Errorf("decode /ingest response: %w", decodeErr)
	}

	knownGood := make(map[string]bool, len(out.IPs))
	for _, ip := range out.IPs {
		knownGood[ip] = true
	}
	return knownGood, nil
}

// poolResponse is the /api/pool payload. Only ip + lastSeen + status are
// needed — the recheck feeder sorts by lastSeen ascending so the oldest-
// checked IPs are rechecked first (mirrors XX-Net's get_ip_sni_host
// pointer walking the handshake-sorted ip_list from the front). Only
// Reachable IPs are returned: re-checking a known-dead IP just burns a
// 2s ping timeout per IP with no useful outcome (it's already marked
// Unreachable in the pool, and re-probing it won't restore it).
type poolResponse struct {
	Version int64 `json:"version"`
	IPs     []struct {
		IP       string `json:"ip"`
		LastSeen string `json:"lastSeen"` // "YYYY-MM-DD HH:MM:SS" or "-"
		Status   string `json:"status"`   // "Reachable" / "Unreachable" / "-"
	} `json:"ips"`
}

type PoolTarget struct {
	IP       string
	LastSeen time.Time
}

// PoolVersioned is a full pool fetch plus the pool revision it was read at,
// so the recheck feeder can switch to /api/pool/changes deltas on subsequent
// cycles instead of re-downloading (and re-rendering server-side) the whole
// pool every cycle.
type PoolVersioned struct {
	Version int64
	Targets []PoolTarget
}

const poolTimeLayout = "2006-01-02 15:04:05"

func parsePoolTargets(rows []struct {
	IP       string `json:"ip"`
	LastSeen string `json:"lastSeen"`
	Status   string `json:"status"`
}) ([]PoolTarget, error) {
	reachable := make([]PoolTarget, 0, len(rows))
	for _, r := range rows {
		if r.Status != "Reachable" {
			continue
		}
		var lastSeen time.Time
		if r.LastSeen != "-" {
			var err error
			lastSeen, err = time.ParseInLocation(poolTimeLayout, r.LastSeen, time.UTC)
			if err != nil {
				return nil, fmt.Errorf("parse lastSeen for %s: %w", r.IP, err)
			}
		}
		reachable = append(reachable, PoolTarget{IP: r.IP, LastSeen: lastSeen})
	}
	return reachable, nil
}

// FetchPool returns every currently-reachable IP of family 4 or 6 in the
// tracked pool, sorted by lastSeen ascending (oldest first), along with the
// pool revision the snapshot was read at. No auth — /api/pool is the same
// public endpoint the home page fetches. The request is deliberately
// UNFILTERED (no ?family= param) so it takes the Workers' zero-parse fast
// path (snapshot chunks served by string concatenation, under the free
// tier's 10ms CPU/invocation limit); the family split happens here in Go,
// where decoding a few MB of JSON costs nothing metered.
func FetchPool(ctx context.Context, apiBase string, family int) (PoolVersioned, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"/api/pool", nil)
	if err != nil {
		return PoolVersioned{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return PoolVersioned{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return PoolVersioned{}, fmt.Errorf("GET /api/pool: %s: %s", resp.Status, body)
	}
	var out poolResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return PoolVersioned{}, fmt.Errorf("decode /api/pool: %w", err)
	}
	targets, err := parsePoolTargets(out.IPs)
	if err != nil {
		return PoolVersioned{}, err
	}
	wantV6 := family == 6
	targets = filterFamily(targets, wantV6)
	sort.SliceStable(targets, func(i, j int) bool {
		return targets[i].LastSeen.Before(targets[j].LastSeen)
	})
	return PoolVersioned{Version: out.Version, Targets: targets}, nil
}

// filterFamily keeps only the requested address family (v6 iff the address
// contains a colon, matching src/ipAddr.ts's isIPv6 convention).
func filterFamily(targets []PoolTarget, wantV6 bool) []PoolTarget {
	out := targets[:0]
	for _, t := range targets {
		if strings.Contains(t.IP, ":") == wantV6 {
			out = append(out, t)
		}
	}
	return out
}

// PoolChanges is one /api/pool/changes delta: the pool rows whose revision
// moved into (since, version]. Targets holds rows still Reachable (new,
// re-added, or merely touched); Removed holds rows whose latest state is
// not Reachable. Reset means the client's `since` cursor predates a pool
// eviction (reset_version) and the whole snapshot must be replaced via a
// full FetchPool.
type PoolChanges struct {
	Reset   bool
	Version int64
	Targets []PoolTarget
	Removed []string
}

// FetchPoolChanges asks /api/pool/changes for rows changed after since.
// Each feeder cycle costs a handful of row reads server-side, versus the
// full-pool render (a ~24k-row scan + join) every /api/pool cycle used to
// cost — the feeder is the single largest D1 reader otherwise. A 503
// ("pool changed while loading" / "retry") is returned as an error; callers
// simply retry on their next poll since their cursor never advanced.
func FetchPoolChanges(ctx context.Context, apiBase string, since int64) (PoolChanges, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/api/pool/changes?since=%d", apiBase, since), nil)
	if err != nil {
		return PoolChanges{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return PoolChanges{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return PoolChanges{}, fmt.Errorf("GET /api/pool/changes: %s: %s", resp.Status, body)
	}
	var out struct {
		Reset   bool  `json:"reset"`
		Version int64 `json:"version"`
		IPs     []struct {
			IP       string `json:"ip"`
			LastSeen string `json:"lastSeen"`
			Status   string `json:"status"`
		} `json:"ips"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return PoolChanges{}, fmt.Errorf("decode /api/pool/changes: %w", err)
	}
	if out.Reset {
		return PoolChanges{Reset: true, Version: out.Version}, nil
	}
	changes := PoolChanges{Version: out.Version}
	for _, r := range out.IPs {
		if r.Status != "Reachable" {
			changes.Removed = append(changes.Removed, r.IP)
			continue
		}
		var lastSeen time.Time
		if r.LastSeen != "-" {
			lastSeen, err = time.ParseInLocation(poolTimeLayout, r.LastSeen, time.UTC)
			if err != nil {
				return PoolChanges{}, fmt.Errorf("parse lastSeen for %s: %w", r.IP, err)
			}
		}
		changes.Targets = append(changes.Targets, PoolTarget{IP: r.IP, LastSeen: lastSeen})
	}
	return changes, nil
}

// submitPayload is the POST /ingest body -- just checks (no Scan row; the
// scans table is gone, checks are written directly to ip_checks).
type submitPayload struct {
	Checks      []store.IPCheck `json:"checks"`
	Maintenance bool            `json:"maintenance"`
	PruneIPs    []string        `json:"pruneIPs"`
}

// Submit posts already-parsed-and-filtered checks to the Cloudflare-hosted
// API (functions/ingest.ts), which writes them to ip_checks via
// insertCheckRows.
// maxSubmitChecks caps how many checks one POST /ingest may carry. The
// handler's Worker CPU scales with request size (JSON parse plus per-IP
// normalization), and during a long submit outage the retained buffer
// grows into the thousands: one giant POST then crosses the Worker CPU
// wall (1102) and every retry dies before reaching D1 -- a livelock only
// a scanner restart (dropping the whole backlog) used to break. Chunked
// POSTs keep each request at a couple of steady-state flushes' size
// (~13-14ms CPU measured) so a backlog drains through the same path that
// made it.
const maxSubmitChecks = 500

// maxSubmitPruneIPs caps the prune IP list of a maintenance POST for the
// same CPU reason. Overflow stays in the scanner's accumulator and rides
// the next maintenance window, draining an outage-sized set over a few
// windows instead of one oversized request.
const maxSubmitPruneIPs = 2000

// SubmitChunked drains checks in maxSubmitChecks-sized POSTs. The
// maintenance flag and (up to maxSubmitPruneIPs) prune candidates ride
// the final POST only, so a failure before it means maintenance was
// never attempted and the accumulator keeps everything. It returns how
// many checks the server committed (chunks before a failure are already
// in D1 -- resubmitting them would double-increment times_seen), how
// many prune IPs the maintenance POST carried, and the prune outcome.
func SubmitChunked(ctx context.Context, apiBase, token string, checks []store.IPCheck, maintenance bool, pruneIPs []string) (accepted int, pruneSent int, pruneOK bool, err error) {
	pruneOK = true
	if len(checks) == 0 {
		if !maintenance || len(pruneIPs) == 0 {
			return 0, 0, true, nil
		}
		ips := pruneIPs[:min(len(pruneIPs), maxSubmitPruneIPs)]
		ok, err := Submit(ctx, apiBase, token, []store.IPCheck{}, true, ips)
		if err != nil {
			return 0, 0, pruneOK, err
		}
		return 0, len(ips), ok, nil
	}
	for accepted < len(checks) {
		end := min(accepted+maxSubmitChecks, len(checks))
		last := end == len(checks)
		if maintenance && last {
			ips := pruneIPs[:min(len(pruneIPs), maxSubmitPruneIPs)]
			ok, err := Submit(ctx, apiBase, token, checks[accepted:end], true, ips)
			if err != nil {
				return accepted, 0, pruneOK, err
			}
			return end, len(ips), ok, nil
		}
		if _, err := Submit(ctx, apiBase, token, checks[accepted:end], false, nil); err != nil {
			return accepted, 0, pruneOK, err
		}
		accepted = end
	}
	return accepted, 0, pruneOK, nil
}

func Submit(ctx context.Context, apiBase, token string, checks []store.IPCheck, maintenance bool, pruneIPs []string) (bool, error) {
	if pruneIPs == nil {
		pruneIPs = []string{}
	}
	body, err := json.Marshal(submitPayload{Checks: checks, Maintenance: maintenance, PruneIPs: pruneIPs})
	if err != nil {
		return false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiBase+"/ingest", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return false, fmt.Errorf("POST /ingest: %s: %s", resp.Status, respBody)
	}
	var out struct {
		PruneOK *bool `json:"pruneOk"`
	}
	decodeErr := json.NewDecoder(resp.Body).Decode(&out)
	_, _ = io.Copy(io.Discard, resp.Body)
	if decodeErr != nil {
		// A 200 means D1 committed. Never retry accepted checks because the
		// response body was truncated, but retain prune candidates because its
		// outcome is unknown. Old servers return valid JSON without pruneOk.
		return false, nil
	}
	return out.PruneOK == nil || *out.PruneOK, nil
}
