package scan

import (
	"context"
	"log"
	"sort"
	"time"

	"github.com/cuthead/gwsdb/internal/ingest"
	"github.com/cuthead/gwsdb/internal/store"
)

// runFlusher submits accumulated checks when either the maximum interval or
// batch size is reached. Checks are written directly to ip_checks (no per-flush
// Scan row — the scans table is gone). Run performs the final flush after all
// producers stop, avoiding a shutdown race with checks still being recorded.
//
// The known-good set (which IPs may have failure rows submitted) is kept
// in memory and refreshed hourly rather than fetched per flush: the only
// consumer of GET /ingest is this flusher, and each flush's own POST
// bumps poolVersion, so any caching on the server side could never hit —
// the memory copy replaces 144 full-pool fetches/day with ~24.
func (s *Scanner) runFlusher(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.FlushInterval)
	defer ticker.Stop()
	wake := (<-chan struct{})(s.flushReady)
	var retryTimer *time.Timer
	var retry <-chan time.Time
	var backoff time.Duration
	resetBackoff := func() {
		backoff = 0
		retry = nil
		wake = s.flushReady
	}
	scheduleRetry := func() {
		if backoff == 0 {
			backoff = min(s.cfg.FlushInterval, time.Minute)
		} else {
			backoff = min(backoff*2, time.Minute)
		}
		if retryTimer == nil {
			retryTimer = time.NewTimer(backoff)
		} else {
			retryTimer.Reset(backoff)
		}
		retry = retryTimer.C
		wake = nil
		log.Printf("scan: flush: retrying in %s", backoff)
	}
	defer func() {
		if retryTimer != nil {
			retryTimer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if retry == nil && !s.flush(ctx) {
				scheduleRetry()
			}
		case <-wake:
			if !s.flush(ctx) {
				scheduleRetry()
			}
		case <-retry:
			if s.flush(ctx) {
				resetBackoff()
			} else {
				scheduleRetry()
			}
		}
	}
}

// flushFinal runs after every producer goroutine has stopped, so no check can
// arrive after the buffer is drained. It retries transient failures within a
// bounded shutdown window instead of dropping the first failed final batch.
func (s *Scanner) flushFinal() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// Flush accumulated prune candidates even when shutdown happens before the
	// next ten-minute maintenance deadline or no checks remain in the buffer.
	s.lastMaintenanceAt = time.Time{}
	for attempt := 1; attempt <= 3; attempt++ {
		s.nextPruneRetryAt = time.Time{}
		if s.flush(ctx) && len(s.pruneIPs) == 0 {
			return
		}
		if attempt == 3 {
			break
		}
		delay := time.Duration(1<<(attempt-1)) * time.Second
		select {
		case <-ctx.Done():
			log.Printf("scan: final flush: %v", ctx.Err())
			return
		case <-time.After(delay):
		}
	}
	log.Printf("scan: final flush: giving up with buffered checks retained only in memory")
}

// knownGoodRefreshInterval is how often the scanner re-fetches the full
// known-good set from the API. Between refreshes the set is extended
// locally with each flush's newly-discovered reachable IPs; the only drift
// is deletions (IPs pruned server-side after their history rolls out of
// the retention window), which self-corrects on the next refresh and is
// harmless in between — a failure row for a since-pruned IP is written to
// ip_checks but updatePoolBatch's UPDATE is a no-op for a non-pool IP.
// Kept well under the server-side snapshot's max age (src/pool.ts's
// SNAPSHOT_MAX_AGE, 60m) so the GET also serves as the render cache's
// background refresher while the scanner runs.
const knownGoodRefreshInterval = 45 * time.Minute

// maintenanceInterval keeps expensive PTR refresh and DNS publication work
// on the old cadence while check ingestion runs as frequent micro-batches.
const maintenanceInterval = 10 * time.Minute
const pruneRetryInterval = time.Minute

// flush drains the check buffer and submits it. If the submit fails, the
// checks are requeued for the next window rather than dropped. Safe to
// call with a cancelled ctx only when passing context.Background() (final
// flush). Only runFlusher's goroutine calls this, so s.knownGood needs no
// locking.
func (s *Scanner) flush(ctx context.Context) bool {
	s.mu.Lock()
	checks := s.checks
	s.checks = nil
	s.inFlightChecks = checks
	scanned := s.scannedCount
	s.scannedCount = 0
	s.mu.Unlock()

	now := time.Now().UTC()
	maintenanceDue := s.lastMaintenanceAt.IsZero() || now.Sub(s.lastMaintenanceAt) >= maintenanceInterval
	maintenance := maintenanceDue && (s.nextPruneRetryAt.IsZero() || !now.Before(s.nextPruneRetryAt))
	if len(checks) == 0 && !(maintenance && len(s.pruneIPs) > 0) {
		log.Printf("scan: flush: nothing to flush")
		return true
	}

	// Deduped successes become the "results" (authoritative hit list for
	// this flush window). Failures stay in checks; FilterChecks keeps only
	// the known-good ones.
	seen := make(map[string]bool, len(checks))
	var results []store.ScanResult
	for _, c := range checks {
		if c.OK && !seen[c.IP] {
			seen[c.IP] = true
			results = append(results, store.ScanResult{IP: c.IP, RTTMs: c.RTTMs})
		}
	}

	flushCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	if s.knownGood == nil || time.Since(s.knownGoodFetchedAt) > knownGoodRefreshInterval {
		fresh, err := ingest.FetchKnownGood(flushCtx, s.cfg.APIBase, s.cfg.Token)
		if err != nil {
			if s.knownGood == nil {
				// Cold start with the API failing (e.g. D1's daily quota
				// exhausted): FilterChecks with a nil set drops every
				// failure anyway, so retain successes only — requeuing the
				// raw buffer would grow it at the full probe rate for as
				// long as the outage lasts.
				kept := requeueSuccesses(checks)
				s.requeue(kept, scanned)
				log.Printf("scan: flush: fetch known-good: %v — retaining %d successes for next flush", err, len(kept))
				return false
			}
			// Stale set is still serviceable; retry the fetch next flush.
			log.Printf("scan: flush: fetch known-good: %v — using stale set (age %s)", err, time.Since(s.knownGoodFetchedAt).Round(time.Minute))
		} else {
			s.knownGood = fresh
			s.knownGoodFetchedAt = time.Now()
		}
	}

	filtered := ingest.FilterChecks(results, checks, s.knownGood, time.Now().UTC())
	// FilterChecks rebuilds IPChecks without ScanMode; re-apply it so the
	// ip_checks rows carry the mode the scanner probed with.
	for i := range filtered {
		filtered[i].ScanMode = s.cfg.ScanMode
	}

	pruneIPs := s.pruneCandidates(filtered, maintenance)
	accepted, pruneSent, pruneOK, err := ingest.SubmitChunked(flushCtx, s.cfg.APIBase, s.cfg.Token, filtered, maintenance, pruneIPs)
	if err != nil {
		// Chunks before the failing POST are committed server-side;
		// resubmitting them would double-increment times_seen. Retain
		// only the remainder.
		remaining := filtered[accepted:]
		if len(remaining) > 0 {
			s.requeue(remaining, scanned)
			log.Printf("scan: flush: submit: %v — accepted %d checks, retaining %d for next flush", err, accepted, len(remaining))
			return false
		}
		// All checks landed; only the maintenance POST failed. The prune
		// set stays in the accumulator for the next window -- fall
		// through to the normal completion path.
		log.Printf("scan: flush: submit (maintenance): %v — %d checks committed, prune deferred", err, accepted)
		pruneOK = false
	}
	maintenanceComplete := maintenance && pruneOK
	if maintenanceComplete {
		s.lastMaintenanceAt = time.Now().UTC()
		s.nextPruneRetryAt = time.Time{}
	}
	s.recordPruneCandidates(filtered, pruneIPs[:pruneSent], pruneOK)
	if maintenance && !pruneOK {
		s.nextPruneRetryAt = time.Now().UTC().Add(pruneRetryInterval)
		log.Printf("scan: flush: history prune failed — retaining %d IPs for next maintenance batch", len(s.pruneIPs))
	}
	s.mergeSubmittedStates(filtered)
	// Extend the in-memory set with this window's discoveries so failures
	// for them pass the filter in later windows without waiting for the
	// hourly refresh.
	for _, r := range results {
		s.knownGood[r.IP] = true
	}
	log.Printf("scan: flushed: %d probes, %d checks, %d found (known-good %d, refreshed %s ago)",
		scanned, len(filtered), len(results), len(s.knownGood), time.Since(s.knownGoodFetchedAt).Round(time.Minute))
	return true
}

// pruneCandidates returns every IP successfully submitted since the previous
// maintenance batch plus the current batch. The server prunes this set once,
// instead of running a history window query after every micro-batch.
func (s *Scanner) pruneCandidates(checks []store.IPCheck, maintenance bool) []string {
	if !maintenance {
		return nil
	}
	all := make(map[string]struct{}, len(s.pruneIPs)+len(checks))
	for ip := range s.pruneIPs {
		all[ip] = struct{}{}
	}
	for _, check := range checks {
		all[check.IP] = struct{}{}
	}
	ips := make([]string, 0, len(all))
	for ip := range all {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return ips
}

// recordPruneCandidates advances the accumulator after a submit round.
// Prune candidates carried by a successful (pruneOK) maintenance POST are
// dropped -- but only the ones actually sent: SubmitChunked caps the list
// per request, and the overflow must survive into the next window. The
// batch's own IPs are added unless the maintenance POST already carried
// them; re-pruning an already-pruned IP is a server-side no-op either
// way, but skipping keeps the accumulator empty after a fully-sent
// window. A failed prune (pruneOK=false) keeps everything.
func (s *Scanner) recordPruneCandidates(checks []store.IPCheck, sentPrune []string, pruneOK bool) {
	if pruneOK {
		for _, ip := range sentPrune {
			delete(s.pruneIPs, ip)
		}
	}
	for _, check := range checks {
		if pruneOK && containsString(sentPrune, check.IP) {
			continue // the maintenance POST carried it
		}
		s.pruneIPs[check.IP] = struct{}{}
	}
}

// containsString reports whether s is in the sorted slice.
func containsString(sorted []string, s string) bool {
	i := sort.SearchStrings(sorted, s)
	return i < len(sorted) && sorted[i] == s
}

// requeueSuccesses keeps only OK rows from a raw check buffer -- used on
// the known-good fetch failure path when no set exists yet: FilterChecks
// with a nil set drops every failure, so retaining them would just grow
// memory until the fetch succeeds.
func requeueSuccesses(checks []store.IPCheck) []store.IPCheck {
	kept := make([]store.IPCheck, 0, len(checks))
	for _, c := range checks {
		if c.OK {
			kept = append(kept, c)
		}
	}
	return kept
}

// maxRetainedChecks is the flush buffer's hard cap. The filtered requeue
// keeps growth at the real-event rate (a few per second at worst), so the
// cap is a belt-and-braces bound against unbounded memory during extended
// submit outages -- a quota-blocked day accumulates well under 50k. When
// it fires, the oldest rows go first (same lost-data class as a restart:
// rechecks and scan hits rediscover them).
const maxRetainedChecks = 50_000

// requeue puts checks back at the front of the buffer if a flush failed,
// so they're retried next window instead of being lost. scanned is
// restored too so the next flush's probe count reflects the full window.
func (s *Scanner) requeue(checks []store.IPCheck, scanned int) {
	s.mu.Lock()
	s.checks = append(checks, s.checks...)
	if len(s.checks) > maxRetainedChecks {
		dropped := len(s.checks) - maxRetainedChecks
		s.checks = s.checks[dropped:]
		log.Printf("scan: flush: retained-checks cap %d reached, dropping %d oldest", maxRetainedChecks, dropped)
	}
	s.inFlightChecks = nil
	s.scannedCount += scanned
	s.mu.Unlock()
}
