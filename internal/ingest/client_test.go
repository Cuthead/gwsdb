package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cuthead/gwsdb/internal/store"
)

func TestSubmitReusesHTTPConnection(t *testing.T) {
	var connections atomic.Int32
	pruneLengths := make(chan int, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body submitPayload
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		pruneLengths <- len(body.PruneIPs)
		_, _ = w.Write([]byte(`{"checks":1}`))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	defer server.Close()

	checks := []store.IPCheck{{IP: "192.0.2.1", OK: true}}
	if _, err := Submit(context.Background(), server.URL, "token", checks, false, nil); err != nil {
		t.Fatalf("first Submit: %v", err)
	}
	if _, err := Submit(context.Background(), server.URL, "token", checks, false, nil); err != nil {
		t.Fatalf("second Submit: %v", err)
	}
	if got := connections.Load(); got != 1 {
		t.Fatalf("connections = %d, want 1", got)
	}
	if first, second := <-pruneLengths, <-pruneLengths; first != 0 || second != 0 {
		t.Fatalf("nil pruneIPs encoded with lengths %d and %d, want explicit empty arrays", first, second)
	}
}

func TestSubmitSendsMaintenancePruneIPs(t *testing.T) {
	received := make(chan submitPayload, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body submitPayload
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		received <- body
		_, _ = w.Write([]byte(`{"checks":1,"pruneOk":false}`))
	}))
	defer server.Close()

	checks := []store.IPCheck{{IP: "192.0.2.1", OK: true}}
	pruneIPs := []string{"192.0.2.1", "192.0.2.2"}
	pruneOK, err := Submit(context.Background(), server.URL, "token", checks, true, pruneIPs)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if pruneOK {
		t.Fatal("pruneOK = true, want false")
	}
	body := <-received
	if !body.Maintenance {
		t.Fatal("maintenance = false, want true")
	}
	if len(body.PruneIPs) != 2 || body.PruneIPs[0] != pruneIPs[0] || body.PruneIPs[1] != pruneIPs[1] {
		t.Fatalf("pruneIPs = %v, want %v", body.PruneIPs, pruneIPs)
	}
}

func TestSubmitRetainsPruneCandidatesOnTruncatedSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"pruneOk":`))
	}))
	defer server.Close()

	pruneOK, err := Submit(context.Background(), server.URL, "token", []store.IPCheck{}, true, []string{"192.0.2.1"})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if pruneOK {
		t.Fatal("pruneOK = true after truncated response, want false")
	}
}

func TestFetchPoolReturnsSortedLastSeen(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The request must be unfiltered so it takes the Workers' zero-parse
		// fast path; the family split happens client-side in Go.
		if got := r.URL.Query().Get("family"); got != "" {
			t.Errorf("family = %q, want %q (unfiltered)", got, "")
		}
		_, _ = w.Write([]byte(`{"version":42,"ips":[{"ip":"2001:db8::2","lastSeen":"2026-08-20 12:00:00","status":"Reachable"},{"ip":"192.0.2.9","lastSeen":"2026-08-21 12:00:00","status":"Reachable"},{"ip":"2001:db8::1","lastSeen":"2026-08-19 12:00:00","status":"Reachable"},{"ip":"2001:db8::3","lastSeen":"2026-08-18 12:00:00","status":"Unreachable"}]}`))
	}))
	defer server.Close()

	snapshot, err := FetchPool(context.Background(), server.URL, 6)
	if err != nil {
		t.Fatalf("FetchPool: %v", err)
	}
	if snapshot.Version != 42 {
		t.Fatalf("version = %d, want 42", snapshot.Version)
	}
	targets := snapshot.Targets
	if len(targets) != 2 || targets[0].IP != "2001:db8::1" || targets[1].IP != "2001:db8::2" {
		t.Fatalf("targets = %+v", targets)
	}
	want := time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)
	if !targets[0].LastSeen.Equal(want) {
		t.Fatalf("lastSeen = %s, want %s", targets[0].LastSeen, want)
	}
}

func TestFetchPoolChangesParsesDeltaAndReset(t *testing.T) {
	var since atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch since.Add(1) {
		case 1:
			if got := r.URL.Query().Get("since"); got != "7" {
				t.Errorf("since = %q, want 7", got)
			}
			_, _ = w.Write([]byte(`{"version":9,"ips":[{"ip":"2001:db8::1","lastSeen":"2026-08-20 12:00:00","status":"Reachable"},{"ip":"192.0.2.9","lastSeen":"2026-08-20 12:00:01","status":"Unreachable"},{"ip":"2001:db8::2","lastSeen":"-","status":"Reachable"}]}`))
		default:
			_, _ = w.Write([]byte(`{"reset":true,"version":12}`))
		}
	}))
	defer server.Close()

	changes, err := FetchPoolChanges(context.Background(), server.URL, 7)
	if err != nil {
		t.Fatalf("FetchPoolChanges: %v", err)
	}
	if changes.Reset {
		t.Fatal("reset = true, want false")
	}
	if changes.Version != 9 {
		t.Fatalf("version = %d, want 9", changes.Version)
	}
	if len(changes.Targets) != 2 || changes.Targets[0].IP != "2001:db8::1" || changes.Targets[1].IP != "2001:db8::2" {
		t.Fatalf("targets = %+v", changes.Targets)
	}
	if !changes.Targets[1].LastSeen.IsZero() {
		t.Fatalf("lastSeen = %s, want zero for %q", changes.Targets[1].LastSeen, "-")
	}
	if len(changes.Removed) != 1 || changes.Removed[0] != "192.0.2.9" {
		t.Fatalf("removed = %+v", changes.Removed)
	}

	changes, err = FetchPoolChanges(context.Background(), server.URL, 9)
	if err != nil {
		t.Fatalf("FetchPoolChanges reset: %v", err)
	}
	if !changes.Reset || changes.Version != 12 || changes.Targets != nil || changes.Removed != nil {
		t.Fatalf("changes = %+v, want reset at 12", changes)
	}
}

func TestSubmitChunkedDrainsBacklogInBoundedPosts(t *testing.T) {
	var mu sync.Mutex
	var posts struct {
		checks []int
		maint  []bool
		prune  []int
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Checks      []json.RawMessage `json:"checks"`
			Maintenance bool              `json:"maintenance"`
			PruneIPs    []string          `json:"pruneIPs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		posts.checks = append(posts.checks, len(body.Checks))
		posts.maint = append(posts.maint, body.Maintenance)
		posts.prune = append(posts.prune, len(body.PruneIPs))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"checks":0,"pruneOk":true}`))
	}))
	defer server.Close()

	checks := make([]store.IPCheck, 1200)
	for i := range checks {
		checks[i] = store.IPCheck{IP: fmt.Sprintf("192.0.2.%d", i%254+1), OK: true}
	}
	pruneIPs := make([]string, 2500)
	for i := range pruneIPs {
		pruneIPs[i] = fmt.Sprintf("198.51.100.%d", i%254+1)
	}

	accepted, pruneSent, pruneOK, err := SubmitChunked(context.Background(), server.URL, "token", checks, true, pruneIPs)
	if err != nil || !pruneOK {
		t.Fatalf("SubmitChunked: accepted=%d pruneSent=%d pruneOK=%v err=%v", accepted, pruneSent, pruneOK, err)
	}
	if accepted != 1200 || pruneSent != maxSubmitPruneIPs {
		t.Fatalf("accepted=%d pruneSent=%d, want 1200/%d", accepted, pruneSent, maxSubmitPruneIPs)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(posts.checks) != 3 {
		t.Fatalf("POST count = %d, want 3", len(posts.checks))
	}
	for i, n := range posts.checks {
		if n > maxSubmitChecks {
			t.Fatalf("POST %d carried %d checks, cap %d", i, n, maxSubmitChecks)
		}
		if i < 2 && posts.maint[i] {
			t.Fatalf("POST %d carried maintenance early", i)
		}
	}
	if !posts.maint[2] || posts.prune[2] != maxSubmitPruneIPs {
		t.Fatalf("maintenance POST: maint=%v prune=%d, want true/%d", posts.maint[2], posts.prune[2], maxSubmitPruneIPs)
	}
}

func TestSubmitChunkedPartialFailureReturnsAcceptedPrefix(t *testing.T) {
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if posts.Add(1) == 2 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"checks":0}`))
	}))
	defer server.Close()

	checks := make([]store.IPCheck, 1200)
	for i := range checks {
		checks[i] = store.IPCheck{IP: fmt.Sprintf("192.0.2.%d", i%254+1), OK: true}
	}
	accepted, _, _, err := SubmitChunked(context.Background(), server.URL, "token", checks, false, nil)
	if err == nil {
		t.Fatal("SubmitChunked should fail on the second POST")
	}
	if accepted != maxSubmitChecks {
		t.Fatalf("accepted = %d, want %d (committed before the failure)", accepted, maxSubmitChecks)
	}
}
