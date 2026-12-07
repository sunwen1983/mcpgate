package cloud

// SSRF guard for user-registered upstreams (spec D4).
//
// Two layers, because either alone loses to the other attack:
//   - Registration/refresh time (ValidateUpstreamURL): the URL's scheme
//     and host are checked, and a hostname that affirmatively resolves
//     to a non-public IP is rejected. A DNS failure fails open — the
//     dial-time guard below is the backstop — so an unresolvable host
//     is not rejected here (it simply cannot serve).
//   - Dial time (SSRFResolver.DialContext): the hostname is resolved
//     again (cached 5 minutes) and the connection is made to the
//     resolved public IP directly, never to the hostname — so a DNS
//     rebinding between validation and dial cannot redirect the
//     connection at a private address.
//
// The guard applies to user-registered upstreams in cloud mode only:
// the OSS YAML path never sets a DialContext, and the local demo
// backend is unaffected. Error strings never include the URL or the
// resolved address.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrSSRFBlocked is the sentinel for a dial or validation that the
// SSRF guard refused. Callers match it with errors.Is.
var ErrSSRFBlocked = errors.New("cloud: SSRF blocked: upstream address is not public")

// LookupFunc resolves a hostname to IPs. It is a parameter (rather
// than a method on a resolver) so the validator stays testable with a
// fake table and the gateway can pass its caching resolver.
type LookupFunc func(ctx context.Context, host string) ([]net.IP, error)

// defaultLookup is the production resolver.
func defaultLookup(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// defaultSSRFCacheTTL is how long DNS results are cached by the
// dial-time resolver (spec: 5 minutes).
const defaultSSRFCacheTTL = 5 * time.Minute

// metadataHostnames are hostnames that always mean a cloud metadata
// service, whatever they resolve to.
var metadataHostnames = map[string]bool{
	"metadata.google.internal": true,
	"metadata.goog":            true,
}

// isPublicIP reports whether ip is a globally routable address: not
// loopback, private (RFC 1918), CGNAT (100.64/10), link-local,
// unspecified, multicast, or "this network" (0.0.0.0/8). IPv4-mapped
// IPv6 forms are judged as their IPv4 address. Documentation and
// benchmarking ranges (192.0.2/24, 198.18/15) are unroutable, not
// internal, so they are not blocked here.
func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 0.0.0.0/8 ("this network") and 100.64.0.0/10 (CGNAT):
		// IsPrivate covers CGNAT on current Go, but check both
		// explicitly so the guard does not depend on that.
		if ip4[0] == 0 {
			return false
		}
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
	}
	return true
}

// isNumericIPForm reports whether host is an integer, hex, or
// octal IP form that net.ParseIP does not parse: "2130706433"
// (127.0.0.1 decimal), "0x7f000001" (hex), "0177.0.0.1" (octal).
// These are ambiguous and never a legitimate public hostname.
func isNumericIPForm(host string) bool {
	if host == "" {
		return false
	}
	if strings.HasPrefix(host, "0x") || strings.HasPrefix(host, "0X") {
		return true
	}
	if _, err := strconv.ParseUint(host, 10, 32); err == nil {
		return true // all digits: a decimal integer IP
	}
	parts := strings.Split(host, ".")
	allNumeric := len(parts) > 0
	for _, p := range parts {
		if p == "" {
			return false
		}
		if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
			return true
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				allNumeric = false
				break
			}
		}
		if !allNumeric {
			break
		}
		// A leading zero on a multi-digit part is octal notation.
		if len(p) > 1 && p[0] == '0' {
			return true
		}
	}
	return false
}

// stripTrailingDot removes one trailing dot (the DNS root), so
// "localhost." is judged like "localhost".
func stripTrailingDot(host string) string {
	return strings.TrimSuffix(host, ".")
}

// isAllowedIP is isPublicIP plus the loopback exemption: when
// allowLoopback is set, 127.0.0.0/8 and ::1 are allowed (the
// operator enables this for the localhost demo server and for local
// test stubs). It never permits RFC 1918, CGNAT, or link-local
// addresses, whatever the flag.
func isAllowedIP(ip net.IP, allowLoopback bool) bool {
	if isPublicIP(ip) {
		return true
	}
	return allowLoopback && ip.IsLoopback()
}

// ValidateUpstreamURL checks a user-registered upstream URL at
// registration/refresh time. It rejects non-http(s) schemes, missing
// hosts, localhost/metadata hostnames, non-public literal IPs,
// numeric IP forms, and hostnames that resolve to any non-public IP.
// A DNS failure fails open (nil): the dial-time guard enforces the
// rule when the connection is actually made. allowLoopback permits
// loopback hosts only (see isAllowedIP); it is off by default and
// set by the operator for the localhost demo server and local test
// stubs.
func ValidateUpstreamURL(ctx context.Context, rawURL string, lookup LookupFunc, allowLoopback bool) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("upstream URL is not an absolute URL: %w", ErrSSRFBlocked)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("upstream URL scheme is not allowed: %w", ErrSSRFBlocked)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("upstream URL has no host: %w", ErrSSRFBlocked)
	}
	host = stripTrailingDot(host)
	lower := strings.ToLower(host)
	if metadataHostnames[lower] {
		return fmt.Errorf("upstream URL host is not public: %w", ErrSSRFBlocked)
	}
	if lower == "localhost" && !allowLoopback {
		return fmt.Errorf("upstream URL host is not public: %w", ErrSSRFBlocked)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !isAllowedIP(ip, allowLoopback) {
			return fmt.Errorf("upstream URL host is not public: %w", ErrSSRFBlocked)
		}
		return nil
	}
	if isNumericIPForm(host) {
		return fmt.Errorf("upstream URL host is not a public address: %w", ErrSSRFBlocked)
	}
	if lookup == nil {
		lookup = defaultLookup
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		// Fail open: the host cannot be reached, and the dial-time
		// guard re-checks when a connection is actually attempted.
		return nil
	}
	for _, ip := range ips {
		if !isAllowedIP(ip, allowLoopback) {
			return fmt.Errorf("upstream URL host is not public: %w", ErrSSRFBlocked)
		}
	}
	return nil
}

// dnsCacheEntry is one cached lookup result. The expiry is computed
// from cachedAt plus the resolver's current ttl at read time, so a
// ttl change (e.g. in tests) takes effect on existing entries.
type dnsCacheEntry struct {
	ips      []net.IP
	cachedAt time.Time
}

// SSRFResolver resolves upstream hostnames with a 5-minute cache and
// enforces the public-IP rule at dial time. It dials the resolved IP
// directly, so no second resolution can rebind the connection.
// allowLoopback permits loopback upstreams (see isAllowedIP); it is
// set at construction and never changes.
type SSRFResolver struct {
	lookup        LookupFunc
	dial          func(ctx context.Context, network, address string) (net.Conn, error)
	allowLoopback bool

	mu    sync.Mutex
	cache map[string]dnsCacheEntry
	ttl   time.Duration
}

// NewSSRFResolver builds a resolver. A nil lookup means the default
// system resolver. allowLoopback permits loopback upstreams only;
// it is off by default.
func NewSSRFResolver(lookup LookupFunc, allowLoopback bool) *SSRFResolver {
	if lookup == nil {
		lookup = defaultLookup
	}
	return &SSRFResolver{
		lookup:        lookup,
		dial:          (&net.Dialer{}).DialContext,
		allowLoopback: allowLoopback,
		cache:         map[string]dnsCacheEntry{},
		ttl:           defaultSSRFCacheTTL,
	}
}

// ValidateURL is ValidateUpstreamURL with the resolver's own lookup
// (cached) and loopback policy, for the gateway's refresh path.
func (r *SSRFResolver) ValidateURL(ctx context.Context, rawURL string) error {
	return ValidateUpstreamURL(ctx, rawURL, r.LookupIP, r.allowLoopback)
}

// allowedIP is the resolver's per-dial policy.
func (r *SSRFResolver) allowedIP(ip net.IP) bool {
	return isAllowedIP(ip, r.allowLoopback)
}

// LookupIP resolves host, consulting the cache first. Literal IPs
// never touch DNS. A failed lookup is not cached, so a transient
// failure does not pin the host as unresolvable.
func (r *SSRFResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	now := time.Now()
	r.mu.Lock()
	if e, ok := r.cache[host]; ok && now.Before(e.cachedAt.Add(r.ttl)) {
		ips := append([]net.IP(nil), e.ips...)
		r.mu.Unlock()
		return ips, nil
	}
	r.mu.Unlock()
	ips, err := r.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.cache[host] = dnsCacheEntry{ips: append([]net.IP(nil), ips...), cachedAt: now}
	r.mu.Unlock()
	return ips, nil
}

// DialContext resolves address, rejects it when no resolved IP is
// public, and otherwise dials the first public IP directly. A
// resolution failure is returned as-is (no dial is attempted); a
// rejected address returns ErrSSRFBlocked.
func (r *SSRFResolver) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := r.LookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if r.allowedIP(ip) {
			return r.dial(ctx, network, net.JoinHostPort(ip.String(), port))
		}
	}
	return nil, fmt.Errorf("upstream address is not public: %w", ErrSSRFBlocked)
}
