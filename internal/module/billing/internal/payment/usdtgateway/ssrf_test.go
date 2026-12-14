package usdtgateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

type staticResolver struct {
	ips map[string][]net.IPAddr
	err error
}

func (r staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.ips[host], nil
}

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:10.1.2.3",
		"198.18.0.1",
		"203.0.113.5",
		"2001:db8::1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if !isBlockedIP(addr) {
			t.Errorf("expected %s to be blocked", raw)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if isBlockedIP(addr) {
			t.Errorf("expected %s to be allowed", raw)
		}
	}
}

func TestSafeDialContextBlocksPrivateAndAllowsWhenConfigured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	blockedClient := NewHTTPClient(false, 2*time.Second)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := blockedClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected loopback request to be blocked when allowPrivateHosts=false")
	}
	if !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("expected ErrBlockedHost, got %v", err)
	}

	allowedClient := NewHTTPClient(true, 2*time.Second)
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp2, err := allowedClient.Do(req2)
	if err != nil {
		t.Fatalf("expected loopback request to succeed when allowPrivateHosts=true, got %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp2.StatusCode)
	}
}

func TestSafeDialContextRejectsMixedPublicAndPrivateDNS(t *testing.T) {
	resolver := staticResolver{
		ips: map[string][]net.IPAddr{
			"mixed.example.com": {
				{IP: net.ParseIP("93.184.216.34")},
				{IP: net.ParseIP("10.0.0.5")},
			},
			"empty.example.com": {},
		},
	}
	dialFn := safeDialContext(false, resolver, &net.Dialer{Timeout: time.Second})
	if _, err := dialFn(context.Background(), "tcp", "mixed.example.com:443"); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("expected ErrBlockedHost for mixed DNS, got %v", err)
	}
	if _, err := dialFn(context.Background(), "tcp", "empty.example.com:443"); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("expected ErrBlockedHost for empty DNS, got %v", err)
	}
}

func TestHTTPClientDisablesRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.com", http.StatusFound)
	}))
	defer srv.Close()

	hc := NewHTTPClient(true, 2*time.Second)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got %d", resp.StatusCode)
	}
}
