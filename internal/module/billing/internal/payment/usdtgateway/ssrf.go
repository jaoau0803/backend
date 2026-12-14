package usdtgateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// ErrBlockedHost is returned when SSRF protection rejects a target IP address.
var ErrBlockedHost = errors.New("usdtgateway: target host resolves to a blocked IP address")

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	thisNetPrefix  = netip.MustParsePrefix("0.0.0.0/8")
	benchmarkPref  = netip.MustParsePrefix("198.18.0.0/15")
	testNet1Prefix = netip.MustParsePrefix("192.0.2.0/24")
	testNet2Prefix = netip.MustParsePrefix("198.51.100.0/24")
	testNet3Prefix = netip.MustParsePrefix("203.0.113.0/24")
	ipv6DocPrefix  = netip.MustParsePrefix("2001:db8::/32")
)

type ipResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// NewHTTPClient returns an http.Client hardened against SSRF and open
// redirects. When allowPrivateHosts is false, all loopback, private,
// link-local, multicast, unspecified, and reserved IPs are rejected after DNS
// resolution and before TCP dialing.
func NewHTTPClient(allowPrivateHosts bool, timeout time.Duration) *http.Client {
	return newHTTPClientWithResolver(allowPrivateHosts, timeout, net.DefaultResolver, &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	})
}

func newHTTPClientWithResolver(allowPrivateHosts bool, timeout time.Duration, resolver ipResolver, dialer *net.Dialer) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           safeDialContext(allowPrivateHosts, resolver, dialer),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func safeDialContext(allowPrivateHosts bool, resolver ipResolver, dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}

		ips, err := resolveHostIPs(ctx, resolver, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: %s resolved to no IP addresses", ErrBlockedHost, host)
		}

		if !allowPrivateHosts {
			for _, ip := range ips {
				if isBlockedIP(ip) {
					return nil, fmt.Errorf("%w: %s -> %s", ErrBlockedHost, host, ip.String())
				}
			}
		}

		var lastErr error
		for _, ip := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

func resolveHostIPs(ctx context.Context, resolver ipResolver, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	ipAddrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve host %q: %w", host, err)
	}
	out := make([]netip.Addr, 0, len(ipAddrs))
	for _, ia := range ipAddrs {
		if a, ok := netip.AddrFromSlice(ia.IP); ok {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

func isBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a.IsLoopback() ||
		a.IsPrivate() ||
		a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() ||
		a.IsMulticast() ||
		a.IsUnspecified() ||
		a.IsInterfaceLocalMulticast() {
		return true
	}
	if cgnatPrefix.Contains(a) ||
		thisNetPrefix.Contains(a) ||
		benchmarkPref.Contains(a) ||
		testNet1Prefix.Contains(a) ||
		testNet2Prefix.Contains(a) ||
		testNet3Prefix.Contains(a) ||
		ipv6DocPrefix.Contains(a) {
		return true
	}
	return false
}
