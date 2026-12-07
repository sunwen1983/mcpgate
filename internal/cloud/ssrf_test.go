package cloud

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeLookup resolves hostnames from a fixed table; unknown hosts fail,
// like a real DNS miss.
func fakeLookup(table map[string][]net.IP) LookupFunc {
	return func(_ context.Context, host string) ([]net.IP, error) {
		ips, ok := table[host]
		if !ok {
			return nil, errors.New("dns: no such host")
		}
		return ips, nil
	}
}

func TestValidateUpstreamURL(t *testing.T) {
	ctx := context.Background()
	public := fakeLookup(map[string][]net.IP{
		"ok.example.com":     {net.ParseIP("93.184.215.14")},
		"evil.example.com":   {net.ParseIP("10.0.0.5")},
		"rebind.example.com": {net.ParseIP("93.184.215.14"), net.ParseIP("192.168.1.1")},
	})
	cases := []struct {
		url     string
		wantErr bool
	}{
		// Literal non-public IPs.
		{"http://127.0.0.1/", true},
		{"http://127.0.0.1:8080/x", true},
		{"http://127.5.6.7/", true},
		{"http://10.0.0.5/", true},
		{"http://172.16.0.9/", true},
		{"http://172.31.255.255/", true},
		{"http://192.168.1.1/", true},
		{"http://169.254.169.254/", true},
		{"http://100.100.100.200/", true},
		{"http://100.64.0.1/", true},
		{"http://[::1]/", true},
		{"http://[fe80::1]/", true},
		// Localhost in its spellings.
		{"http://localhost:8080/", true},
		{"http://localhost./", true},
		{"http://LOCALHOST/", true},
		{"http://metadata.google.internal/", true},
		// Integer / hex / octal IP forms (Go's net.ParseIP does not
		// parse these, so they must be rejected explicitly).
		{"http://2130706433/", true}, // 127.0.0.1 decimal
		{"http://0x7f000001/", true}, // 127.0.0.1 hex
		{"http://0177.0.0.1/", true}, // 127.0.0.1 octal first octet
		{"http://3232235777/", true}, // 192.168.1.1 decimal
		// Schemes and malformed URLs.
		{"gopher://example.com/", true},
		{"ftp://example.com/", true},
		{"//127.0.0.1/", true},
		{"http://", true},
		{"", true},
		// Hostnames resolved by the lookup.
		{"http://evil.example.com/", true},
		{"http://rebind.example.com/", true}, // one answer is private
		// DNS failure fails open: the dial-time guard is the backstop
		// (existing tests register unresolvable hosts like fake-a).
		{"http://unresolvable.example.com/", false},
		// Public URLs pass.
		{"http://ok.example.com/", false},
		{"https://ok.example.com:8443/mcp", false},
		{"http://8.8.8.8/", false},
		{"https://93.184.215.14:443/", false},
	}
	for _, tc := range cases {
		if err := ValidateUpstreamURL(ctx, tc.url, public, false); (err != nil) != tc.wantErr {
			t.Errorf("ValidateUpstreamURL(%q) err = %v, wantErr = %v", tc.url, err, tc.wantErr)
		}
	}
}

func TestSSRFResolverDialContext(t *testing.T) {
	ctx := context.Background()
	lookup := fakeLookup(map[string][]net.IP{
		"evil.example.com": {net.ParseIP("10.0.0.5")},
		"ok.example.com":   {net.ParseIP("93.184.215.14")},
	})
	r := NewSSRFResolver(lookup, false)
	// Stub the underlying dial so the test never touches the network:
	// the guard's job is to decide *whether* to dial, and with what
	// address. net.Pipe stands in for the connection.
	var dialed []string
	r.dial = func(_ context.Context, network, address string) (net.Conn, error) {
		dialed = append(dialed, network+"/"+address)
		c, _ := net.Pipe()
		return c, nil
	}

	// A hostname resolving to a private IP is blocked at dial time,
	// and the underlying dial is never attempted.
	if _, err := r.DialContext(ctx, "tcp", "evil.example.com:8080"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("DialContext(evil) err = %v, want ErrSSRFBlocked", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("dial attempted for blocked host: %v", dialed)
	}
	// A literal loopback address is blocked without any lookup.
	if _, err := r.DialContext(ctx, "tcp", "127.0.0.1:8080"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("DialContext(127.0.0.1) err = %v, want ErrSSRFBlocked", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("dial attempted for loopback: %v", dialed)
	}
	// A public host dials the resolved IP directly — not the hostname
	// — so no second resolution can rebind the connection (TOCTOU).
	conn, err := r.DialContext(ctx, "tcp", "ok.example.com:8080")
	if err != nil {
		t.Fatalf("DialContext(ok) err = %v", err)
	}
	defer conn.Close()
	if len(dialed) != 1 || dialed[0] != "tcp/93.184.215.14:8080" {
		t.Fatalf("dialed = %v, want [tcp/93.184.215.14:8080]", dialed)
	}
	// A DNS failure at dial time is a dial failure, not an SSRF block:
	// nothing is dialed, and the caller sees the resolution error.
	if _, err := r.DialContext(ctx, "tcp", "missing.example.com:8080"); err == nil || errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("DialContext(missing) err = %v, want a resolution error, not SSRF-blocked", err)
	}
	if len(dialed) != 1 {
		t.Fatalf("dial attempted after DNS failure: %v", dialed)
	}
}

func TestSSRFResolverCachesLookups(t *testing.T) {
	ctx := context.Background()
	calls := 0
	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		calls++
		return []net.IP{net.ParseIP("93.184.215.14")}, nil
	}
	r := NewSSRFResolver(lookup, false)
	if _, err := r.LookupIP(ctx, "ok.example.com"); err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if _, err := r.LookupIP(ctx, "ok.example.com"); err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if calls != 1 {
		t.Fatalf("lookup called %d times, want 1 (cached)", calls)
	}
	// After the TTL the entry is re-resolved.
	r.ttl = time.Millisecond
	time.Sleep(2 * time.Millisecond)
	if _, err := r.LookupIP(ctx, "ok.example.com"); err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if calls != 2 {
		t.Fatalf("lookup called %d times after expiry, want 2", calls)
	}
}

func TestSSRFResolverCachesFailuresOpen(t *testing.T) {
	// A DNS failure is not cached as a block: the next lookup retries
	// (and may succeed if the name appears).
	ctx := context.Background()
	calls := 0
	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("dns: no such host")
		}
		return []net.IP{net.ParseIP("93.184.215.14")}, nil
	}
	r := NewSSRFResolver(lookup, false)
	if _, err := r.LookupIP(ctx, "flaky.example.com"); err == nil {
		t.Fatal("first LookupIP unexpectedly succeeded")
	}
	ips, err := r.LookupIP(ctx, "flaky.example.com")
	if err != nil {
		t.Fatalf("second LookupIP: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("93.184.215.14")) {
		t.Fatalf("LookupIP = %v", ips)
	}
	if calls != 2 {
		t.Fatalf("lookup called %d times, want 2 (failure not cached)", calls)
	}
}

// TestSSRFAllowLoopback: the operator's loopback exemption permits
// loopback hosts only. RFC 1918 and link-local addresses stay
// rejected even with the exemption on, and the dialer enforces the
// same rule.
func TestSSRFAllowLoopback(t *testing.T) {
	ctx := context.Background()
	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	for _, url := range []string{"http://localhost:8080/", "http://127.0.0.1:8080/", "http://[::1]:8080/"} {
		if err := ValidateUpstreamURL(ctx, url, lookup, true); err != nil {
			t.Errorf("ValidateUpstreamURL(%q, allowLoopback) = %v, want nil", url, err)
		}
	}
	for _, url := range []string{"http://10.0.0.5/", "http://192.168.1.1/", "http://169.254.169.254/"} {
		if err := ValidateUpstreamURL(ctx, url, lookup, true); err == nil {
			t.Errorf("ValidateUpstreamURL(%q, allowLoopback) = nil, want rejection", url)
		}
	}
	// The dialer enforces the same rule: a loopback dial succeeds,
	// a private dial is refused, with the same resolver.
	errFakeConn := errors.New("fake dial")
	r := NewSSRFResolver(lookup, true)
	dialed := ""
	r.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = addr
		return nil, errFakeConn
	}
	if _, err := r.DialContext(ctx, "tcp", "localhost:8080"); !errors.Is(err, errFakeConn) {
		t.Errorf("DialContext(localhost, allowLoopback) = %v, want a dial attempt (errFakeConn)", err)
	}
	if dialed != "127.0.0.1:8080" {
		t.Errorf("DialContext dialed %q, want 127.0.0.1:8080", dialed)
	}
	private := func(_ context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.1.2.3")}, nil
	}
	r2 := NewSSRFResolver(private, true)
	if _, err := r2.DialContext(ctx, "tcp", "example.com:8080"); !errors.Is(err, ErrSSRFBlocked) {
		t.Errorf("DialContext(private, allowLoopback) = %v, want ErrSSRFBlocked", err)
	}
}

func TestIsPublicIP(t *testing.T) {
	public := []string{"8.8.8.8", "93.184.215.14", "2001:4860:4860::8888", "192.0.2.1"}
	for _, s := range public {
		if !isPublicIP(net.ParseIP(s)) {
			t.Errorf("isPublicIP(%s) = false, want true", s)
		}
	}
	blocked := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1",
		"169.254.169.254", "100.64.0.1", "100.100.100.200",
		"::1", "fe80::1", "0.0.0.0", "::", "224.0.0.1",
	}
	for _, s := range blocked {
		if isPublicIP(net.ParseIP(s)) {
			t.Errorf("isPublicIP(%s) = true, want false", s)
		}
	}
	// IPv4-mapped IPv6 forms must be judged as their IPv4 address.
	if isPublicIP(net.ParseIP("::ffff:127.0.0.1")) {
		t.Error("isPublicIP(::ffff:127.0.0.1) = true, want false")
	}
	if !isPublicIP(net.ParseIP("::ffff:8.8.8.8")) {
		t.Error("isPublicIP(::ffff:8.8.8.8) = false, want true")
	}
	// The error message must not leak the address.
	err := ValidateUpstreamURL(context.Background(), "http://127.0.0.1/", nil, false)
	if err == nil || !strings.Contains(err.Error(), "not public") {
		t.Fatalf("ValidateUpstreamURL error = %v, want a 'not public' error", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("ValidateUpstreamURL error leaks the address: %v", err)
	}
}
