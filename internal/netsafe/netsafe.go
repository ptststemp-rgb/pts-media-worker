// Package netsafe provides an HTTP transport that only reaches public IP
// addresses, closing both SSRF and DNS-rebinding gaps for server-side fetches.
package netsafe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Transport returns a proxy-free transport that resolves once, rejects any
// non-public answer and dials the checked IP instead of the hostname.
func Transport() *http.Transport {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy:               nil,
		DialContext:         dial(dialer),
		TLSHandshakeTimeout: 8 * time.Second,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
	}
}

// CheckURL rejects non-HTTPS URLs, credentials and fragments.
func CheckURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return errors.New("source must be a plain HTTPS URL")
	}
	if parsed.Fragment != "" {
		return errors.New("source URL must not contain a fragment")
	}
	return nil
}

func dial(dialer *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		answers, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(answers) == 0 {
			return nil, errors.New("could not resolve host")
		}
		for _, answer := range answers {
			if IsPublic(answer.IP) {
				return dialer.DialContext(ctx, network, net.JoinHostPort(answer.IP.String(), port))
			}
		}
		return nil, errors.New("refusing to connect to a non-public address")
	}
}

// IsPublic reports whether an address is globally routable.
func IsPublic(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 { // carrier-grade NAT
			return false
		}
		if v4[0] == 192 && v4[1] == 0 && v4[2] == 0 { // protocol assignments
			return false
		}
	}
	return true
}
