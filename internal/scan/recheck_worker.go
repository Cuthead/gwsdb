package scan

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"sort"
	"time"

	"github.com/cuthead/gwsdb/internal/ingest"
	"github.com/cuthead/gwsdb/internal/recheck"
)

// runRecheckFeeder keeps one address family's tracked pool in memory and
// feeds it into jobs, oldest-first by lastSeen. The initial cycle (and any
// cycle after a reset signal) does one full /api/pool?family=N fetch; every
// later cycle asks /api/pool/changes for just the rows whose pool revision
// moved since the last fetch and merges them into the in-memory pool. The
// old behavior — re-fetching and re-rendering the whole pool server-side
// every cycle — was the single largest D1 reader (~24k rows per cycle, both
// families), for data that mostly hadn't changed. Deletions aren't
// representable in a delta, so the server folds them into reset_version and
// signals reset:true, on which the feeder drops its map and refetches in
// full. It blocks on jobs when workers are slow, so a full pool cycle
// naturally takes pool_size / recheck_workers * interval — the feeder
// doesn't re-poll until the previous batch has been consumed and one
// recheck interval has passed, preventing rapid repeats of a small pool.
// Stops on ctx cancellation.
//
// This mirrors XX-Net's IpManager scan_ip_worker recheck mode: when the
// pool is full, the scan worker stops scanning new IPs and instead
// pulls from get_ip_sni_host (the sorted ip_list) to re-verify existing
// IPs. IPv4 and IPv6 use independent feeders so a large pool in one family
// cannot delay the next cycle of the other family.
func (s *Scanner) runRecheckFeeder(ctx context.Context, jobs chan<- ingest.PoolTarget, ipv6Only bool) {
	family := "IPv4"
	if ipv6Only {
		family = "IPv6"
	}
	familyNumber := 4
	if ipv6Only {
		familyNumber = 6
	}
	// pool is this family's Reachable set, ip -> lastSeen. version is the
	// pool revision it was synced through; havePool is false until the
	// first successful full fetch (and after a reset).
	pool := make(map[string]time.Time)
	var version int64
	havePool := false
	for {
		if ctx.Err() != nil {
			return
		}
		if !havePool {
			fetchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			snapshot, err := ingest.FetchPool(fetchCtx, s.cfg.APIBase, familyNumber)
			cancel()
			if err != nil {
				log.Printf("scan: %s recheck feeder: fetch pool: %v — retrying in 30s", family, err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(30 * time.Second):
				}
				continue
			}
			clear(pool)
			// FetchPool fetches the full pool unfiltered and splits by
			// family client-side: a ?family= request would take the
			// server's filtered path (JSON parse + filter + re-stringify
			// of every snapshot chunk), while the unfiltered one rides
			// the zero-parse concatenation fast path. The client-side
			// split parses addresses anyway, so it costs nothing extra.
			ipv4, ipv6 := splitPoolByFamily(snapshot.Targets)
			matching := ipv4
			if ipv6Only {
				matching = ipv6
			}
			for _, t := range matching {
				pool[t.IP] = t.LastSeen
			}
			version = snapshot.Version
			havePool = true
			s.seedRecheckStates(matching)
			log.Printf("scan: %s recheck feeder: full fetch: %d reachable IPs (revision %d)", family, len(pool), version)
		} else {
			fetchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			changes, err := ingest.FetchPoolChanges(fetchCtx, s.cfg.APIBase, version)
			cancel()
			if err != nil {
				log.Printf("scan: %s recheck feeder: fetch changes: %v — retrying in 30s", family, err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(30 * time.Second):
				}
				continue
			}
			if changes.Reset {
				// Rows were evicted from the pool since our cursor; deltas
				// can't express a deletion, so replace the whole snapshot.
				log.Printf("scan: %s recheck feeder: pool reset at revision %d — refetching in full", family, changes.Version)
				havePool = false
				continue
			}
			added, removed := applyPoolChanges(pool, changes, ipv6Only)
			version = changes.Version
			s.seedRecheckStates(changes.Targets)
			if len(added) > 0 || len(removed) > 0 {
				log.Printf("scan: %s recheck feeder: delta at revision %d: +%d/-%d (pool %d)", family, version, len(added), len(removed), len(pool))
			}
		}
		if len(pool) == 0 {
			log.Printf("scan: %s recheck feeder: pool empty — waiting 60s", family)
			select {
			case <-ctx.Done():
				return
			case <-time.After(60 * time.Second):
			}
			continue
		}
		targets := sortedPoolTargets(pool)
		log.Printf("scan: %s recheck feeder: queued %d IPs (oldest first)", family, len(targets))
		feedRecheckJobs(ctx, jobs, targets)
		log.Printf("scan: %s recheck feeder: cycle consumed — waiting %s before next cycle", family, s.cfg.RecheckInterval)
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.cfg.RecheckInterval):
		}
	}
}

// applyPoolChanges merges one family's rows from a changes response into
// the feeder's pool: Reachable rows upsert (an IP flipping back to Reachable
// re-enters the recheck queue), non-Reachable rows drop out (re-probing a
// known-dead IP burns a ping timeout with no useful outcome — same gate as
// FetchPool's Reachable filter). Returns the applied adds/removes for
// logging. The other family's rows are ignored — each feeder maintains only
// its own half.
func applyPoolChanges(pool map[string]time.Time, changes ingest.PoolChanges, ipv6Only bool) (added, removed []string) {
	v4, v6 := splitPoolByFamily(changes.Targets)
	matching := v4
	if ipv6Only {
		matching = v6
	}
	for _, t := range matching {
		pool[t.IP] = t.LastSeen
		added = append(added, t.IP)
	}
	for _, ip := range changes.Removed {
		// Same family classification as splitPoolByFamily (Is4, not !Is6,
		// so v4-mapped addresses classify identically in both places).
		if addr, err := netip.ParseAddr(ip); err == nil && addr.Is4() != ipv6Only {
			if _, ok := pool[ip]; ok {
				delete(pool, ip)
				removed = append(removed, ip)
			}
		}
	}
	return added, removed
}

// sortedPoolTargets returns the pool as a queue, oldest lastSeen first.
func sortedPoolTargets(pool map[string]time.Time) []ingest.PoolTarget {
	targets := make([]ingest.PoolTarget, 0, len(pool))
	for ip, lastSeen := range pool {
		targets = append(targets, ingest.PoolTarget{IP: ip, LastSeen: lastSeen})
	}
	sort.SliceStable(targets, func(i, j int) bool {
		return targets[i].LastSeen.Before(targets[j].LastSeen)
	})
	return targets
}

func splitPoolByFamily(pool []ingest.PoolTarget) (ipv4, ipv6 []ingest.PoolTarget) {
	for _, target := range pool {
		addr, err := netip.ParseAddr(target.IP)
		if err != nil {
			log.Printf("scan: recheck feeder: invalid IP %q: %v", target.IP, err)
			continue
		}
		if addr.Is4() {
			ipv4 = append(ipv4, target)
		} else {
			ipv6 = append(ipv6, target)
		}
	}
	return ipv4, ipv6
}

func feedRecheckJobs(ctx context.Context, jobs chan<- ingest.PoolTarget, targets []ingest.PoolTarget) {
	for _, target := range targets {
		select {
		case <-ctx.Done():
			return
		case jobs <- target:
		}
	}
}

// runRecheckWorker consumes IPs from jobs (fed by runRecheckFeeder),
// runs the ping gate + CheckSNI probe, and records the result for the
// flusher to submit. With PingCount=3 any-reply semantics the gate
// fails only on genuinely ICMP-dead targets, saving the TCP dial
// timeout those would otherwise burn. Stops on ctx cancellation. Same
// Interval sleep between probes as scan workers, so the two
// populations share the probe-rate budget.
func (s *Scanner) runRecheckWorker(ctx context.Context, jobs <-chan ingest.PoolTarget) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.cfg.Interval):
		}
		if !s.netMon.OK() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case target := <-jobs:
			// Ping gate: PingCount=3 with any-reply-passes cuts the
			// per-datagram ~25% GFW path loss to ~1.6%, so a gate failure
			// now means the target is genuinely ICMP-dead — skip the TCP
			// probe and record reason=ping. (The old single-shot gate
			// misfired a quarter of the time on healthy pool IPs.)
			pingCtx, pingCancel := context.WithTimeout(ctx, s.cfg.PingConfig.PingBudget())
			ping := recheck.Ping(pingCtx, target.IP, s.cfg.PingConfig)
			pingCancel()
			if !ping.OK {
				s.recordRecheck(target, recheck.Result{
					Reason: "ping",
					Detail: fmt.Sprintf("%s error=%s", recheck.ProbeParams(s.cfg.ProbeConfig), ping.Err),
				})
				continue
			}
			probeCtx, cancel := context.WithTimeout(ctx, s.cfg.ProbeTimeout)
			result := recheck.CheckSNI(probeCtx, target.IP, s.cfg.ProbeConfig)
			cancel()
			s.recordRecheck(target, result)
		}
	}
}
