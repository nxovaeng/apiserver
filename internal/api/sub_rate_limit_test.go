package api_test

import (
	"fmt"
	"net/http"
	"testing"
)

// TestSubscriptionRateLimitPerUser verifies the subscription limiter is
// keyed by (client IP, user_sub_path): one user exhausting their 30/min
// quota must not block another user behind the same egress IP.
func TestSubscriptionRateLimitPerUser(t *testing.T) {
	srv, _, _ := setupTestServer(t)
	h := srv.Handler()
	ip := "198.51.100.77:9999"

	// Unknown sub-paths return 404 (user not found) but still consume
	// quota, which is exactly what the limiter measures here.
	get := func(path string) int {
		t.Helper()
		rec := doRequest(t, h, http.MethodGet, "/d/"+path, "", nil, ip)
		return rec.Code
	}

	// User A: 30 requests pass, the 31st is rate limited.
	for i := 0; i < 30; i++ {
		if code := get("user-a-path"); code == http.StatusTooManyRequests {
			t.Fatalf("user A rate limited early at request %d", i+1)
		}
	}
	if code := get("user-a-path"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on user A request 31, got %d", code)
	}

	// User B from the same IP still has a full quota.
	if code := get("user-b-path"); code == http.StatusTooManyRequests {
		t.Fatalf("user B blocked by user A's quota: got 429")
	}
	for i := 1; i < 30; i++ {
		if code := get("user-b-path"); code == http.StatusTooManyRequests {
			t.Fatalf("user B rate limited early at request %d", i+1)
		}
	}
	if code := get("user-b-path"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on user B request 31, got %d", code)
	}
}

// TestSubscriptionRateLimitIPCeiling verifies the per-IP ceiling: rotating
// random sub-paths must not bypass the limit entirely. Ten distinct paths
// x 30 requests each exhaust the 300/min/IP ceiling, so a fresh 11th
// path (whose per-user bucket is empty) is still rate limited.
func TestSubscriptionRateLimitIPCeiling(t *testing.T) {
	srv, _, _ := setupTestServer(t)
	h := srv.Handler()
	ip := "198.51.100.78:9999"

	for p := 0; p < 10; p++ {
		path := fmt.Sprintf("ceiling-path-%d", p)
		for i := 0; i < 30; i++ {
			rec := doRequest(t, h, http.MethodGet, "/d/"+path, "", nil, ip)
			if rec.Code == http.StatusTooManyRequests {
				t.Fatalf("rate limited early at path %d request %d", p, i+1)
			}
		}
	}
	rec := doRequest(t, h, http.MethodGet, "/d/ceiling-path-fresh", "", nil, ip)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 via IP ceiling on fresh path, got %d", rec.Code)
	}
}
