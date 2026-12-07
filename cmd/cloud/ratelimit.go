package main

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	defaultAuthRateLimitMax    = 10
	defaultAuthRateLimitWindow = time.Minute
	maxTrackedIPs              = 10000
)

type ipWindow struct {
	windowStart time.Time
	count       int
}

// ipRateLimiter is a simple in-memory fixed-window per-IP rate limiter
// used to throttle OAuth login/callback/signup attempts.
type ipRateLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	now     func() time.Time
	entries map[string]*ipWindow
}

func newIPRateLimiter(max int, window time.Duration, now func() time.Time) *ipRateLimiter {
	if max <= 0 {
		max = defaultAuthRateLimitMax
	}
	if window <= 0 {
		window = defaultAuthRateLimitWindow
	}
	if now == nil {
		now = time.Now
	}
	return &ipRateLimiter{
		max:     max,
		window:  window,
		now:     now,
		entries: make(map[string]*ipWindow),
	}
}

// allow reports whether ip may make another request at the current time.
func (l *ipRateLimiter) allow(ip string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.entries) > maxTrackedIPs {
		for k, v := range l.entries {
			if now.Sub(v.windowStart) >= l.window {
				delete(l.entries, k)
			}
		}
	}

	e, ok := l.entries[ip]
	if !ok || now.Sub(e.windowStart) >= l.window {
		l.entries[ip] = &ipWindow{windowStart: now, count: 1}
		return true
	}
	if e.count >= l.max {
		return false
	}
	e.count++
	return true
}

// clientIP extracts the remote IP from r.RemoteAddr without trusting
// spoofable client-supplied forwarding headers.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
