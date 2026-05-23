package exit

import (
	"net/http"
	"testing"
	"time"
)

func TestIPRateLimiter_Allow(t *testing.T) {
	// Rate limiter with limit = 3 and window = 100ms
	rl := newIPRateLimiter(3, 100*time.Millisecond)
	defer rl.stop()

	ip := "192.168.1.1"

	// First 3 requests should be allowed
	if !rl.Allow(ip) {
		t.Fatal("Request 1 should be allowed")
	}
	if !rl.Allow(ip) {
		t.Fatal("Request 2 should be allowed")
	}
	if !rl.Allow(ip) {
		t.Fatal("Request 3 should be allowed")
	}

	// 4th request should be rate-limited
	if rl.Allow(ip) {
		t.Fatal("Request 4 should be rate-limited")
	}

	// Different IP should be allowed
	otherIP := "10.0.0.1"
	if !rl.Allow(otherIP) {
		t.Fatal("Request from different IP should be allowed")
	}

	// Wait for the window to slide past
	time.Sleep(120 * time.Millisecond)

	// Requests should be allowed again
	if !rl.Allow(ip) {
		t.Fatal("Request should be allowed after window expires")
	}
}

func TestExtractIP(t *testing.T) {
	req1, _ := http.NewRequest("POST", "/tunnel", nil)
	req1.RemoteAddr = "1.2.3.4:5678"
	if ip := extractIP(req1); ip != "1.2.3.4" {
		t.Errorf("Expected 1.2.3.4, got %q", ip)
	}

	req2, _ := http.NewRequest("POST", "/tunnel", nil)
	req2.RemoteAddr = "invalid-address"
	if ip := extractIP(req2); ip != "invalid-address" {
		t.Errorf("Expected invalid-address, got %q", ip)
	}
}
