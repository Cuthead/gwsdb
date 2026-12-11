package ingest

import (
	"testing"
	"time"

	"github.com/cuthead/gwsdb/internal/store"
)

func TestFilterChecksPreservesReasonForSuccessAndFailure(t *testing.T) {
	now := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	results := []store.ScanResult{
		{IP: "192.0.2.1", RTTMs: 50},
	}
	checks := []store.IPCheck{
		{IP: "192.0.2.1", OK: true, RTTMs: 50, Reason: "scan:ok", Detail: "got_code=200", CheckedAt: now},
		{IP: "192.0.2.2", OK: false, Reason: "recheck:ping", Detail: "ping timeout", CheckedAt: now},
		{IP: "192.0.2.3", OK: false, Reason: "scan:dial", Detail: "dial timeout", CheckedAt: now}, // unknown failure, should be dropped
	}
	knownGood := map[string]bool{
		"192.0.2.1": true,
		"192.0.2.2": true,
	}

	filtered := FilterChecks(results, checks, knownGood, now)
	if len(filtered) != 2 {
		t.Fatalf("filtered count = %d, want 2", len(filtered))
	}
	if filtered[0].Reason != "scan:ok" {
		t.Errorf("filtered[0].Reason = %q, want %q", filtered[0].Reason, "scan:ok")
	}
	if filtered[1].Reason != "recheck:ping" {
		t.Errorf("filtered[1].Reason = %q, want %q", filtered[1].Reason, "recheck:ping")
	}
}

func TestFilterChecksCollapsesDuplicateFailuresPerIP(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	later := now.Add(7 * time.Second)
	results := []store.ScanResult{}
	// Same dead pool IP hit three times within one flush window: only the
	// newest failure may survive (each would cost an ip_checks row + index
	// writes server-side, and the pool-state gate can't dedupe them
	// intra-batch).
	checks := []store.IPCheck{
		{IP: "192.0.2.9", OK: false, Reason: "scan:dial", Detail: "dial timeout", CheckedAt: now},
		{IP: "192.0.2.9", OK: false, Reason: "scan:sni", Detail: "sni timeout", CheckedAt: now.Add(2 * time.Second)},
		{IP: "192.0.2.9", OK: false, Reason: "recheck:ping", Detail: "ping timeout", CheckedAt: later},
	}
	knownGood := map[string]bool{"192.0.2.9": true}

	filtered := FilterChecks(results, checks, knownGood, now)
	if len(filtered) != 1 {
		t.Fatalf("filtered count = %d, want 1 (newest failure only)", len(filtered))
	}
	if filtered[0].Reason != "recheck:ping" {
		t.Errorf("filtered[0].Reason = %q, want %q (newest)", filtered[0].Reason, "recheck:ping")
	}
	if !filtered[0].CheckedAt.Equal(later) {
		t.Errorf("filtered[0].CheckedAt = %v, want %v", filtered[0].CheckedAt, later)
	}

	// A success and a failure for the same IP in one window are a real
	// state transition and must both survive.
	mixed := []store.IPCheck{
		{IP: "192.0.2.10", OK: true, Reason: "scan:ok", RTTMs: 40, CheckedAt: now},
		{IP: "192.0.2.10", OK: false, Reason: "recheck:ping", Detail: "ping timeout", CheckedAt: later},
	}
	filtered = FilterChecks(results, mixed, map[string]bool{"192.0.2.10": true}, now)
	if len(filtered) != 2 {
		t.Fatalf("filtered count = %d, want 2 (success+failure transition)", len(filtered))
	}
}
