// Package publicip discovers the caller's own public IPv4 address.
//
// It is used to scope firewall rules to the machine running codebox, so a
// break-glass SSH allowance opens the box to one address rather than to the
// whole internet.
package publicip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	// lookupTimeout bounds the whole discovery attempt, including fallbacks.
	lookupTimeout = 10 * time.Second

	// attemptTimeout bounds each resolver. With a single shared deadline, a
	// resolver that accepted the connection and then hung consumed the whole
	// budget, so the fallbacks never ran -- defeating their purpose.
	attemptTimeout = 3 * time.Second
)

// maxResponseBytes caps how much of a response is read. These endpoints return
// a single address, so anything larger is a misbehaving or hostile server.
const maxResponseBytes = 64

// resolvers are queried in order until one succeeds.
//
// Several independent providers are listed because this runs at the moment a
// user is trying to recover access to a box, which is the worst possible time
// for a single third party to be unreachable.
//
// Every one answers over IPv4 only. Boxes are reached on their public IPv4
// address, so an allowance for this machine's IPv6 address -- which dual-stack
// resolvers return on an IPv6-capable network -- never matches and leaves SSH
// blocked while reporting success.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var resolvers = []string{
	"https://api4.ipify.org",
	"https://ipv4.icanhazip.com",
	"https://v4.ident.me",
}

// cgnat is the shared address space carriers use behind NAT (RFC 6598). A
// resolver never legitimately reports it as a public address.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Detect returns the caller's public IPv4 address.
//
// client may be nil, in which case a client that dials over IPv4 only is
// used.
func Detect(ctx context.Context, client *http.Client) (netip.Addr, error) {
	if client == nil {
		client = ipv4Client()
	}

	return detect(ctx, client, resolvers, attemptTimeout)
}

func detect(ctx context.Context, client *http.Client, urls []string, perAttempt time.Duration) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	var errs []error

	for _, url := range urls {
		addr, err := queryWithTimeout(ctx, client, url, perAttempt)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", url, err))

			if ctx.Err() != nil {
				break
			}

			continue
		}

		return addr, nil
	}

	return netip.Addr{}, fmt.Errorf(
		"could not determine this machine's public IPv4 address; pass the CIDR explicitly: %w",
		errors.Join(errs...),
	)
}

// ipv4Client returns an HTTP client that only dials over IPv4, so a
// resolver reached over IPv6 cannot report an IPv6 address.
func ipv4Client() *http.Client {
	dialer := &net.Dialer{Timeout: attemptTimeout}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		TLSHandshakeTimeout: attemptTimeout,
	}

	return &http.Client{Timeout: lookupTimeout, Transport: transport}
}

func queryWithTimeout(ctx context.Context, client *http.Client, url string, timeout time.Duration) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	return query(ctx, client, url)
}

// query asks a single resolver for the caller's address.
func query(ctx context.Context, client *http.Client, url string) (netip.Addr, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}

	defer func() {
		// Drain before closing so the connection can be reused. Neither error
		// can affect the address we came for.
		_, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		ignore(copyErr)
		ignore(resp.Body.Close())
	}()

	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("unexpected status %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return netip.Addr{}, err
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("response was not an IP address: %w", err)
	}

	return validate(addr.Unmap())
}

// validate accepts only a globally routable IPv4 address.
func validate(addr netip.Addr) (netip.Addr, error) {
	switch {
	case !addr.Is4():
		return netip.Addr{}, fmt.Errorf("got %s, which is not an IPv4 address", addr)
	case addr.IsPrivate(), addr.IsLoopback(), addr.IsLinkLocalUnicast(), addr.IsUnspecified(),
		addr.IsMulticast(), cgnat.Contains(addr):
		return netip.Addr{}, fmt.Errorf("got %s, which is not a public address", addr)
	}

	return addr, nil
}

// ignore deliberately discards an error that cannot affect the outcome.
// It exists so that discarding is explicit and greppable rather than a bare
// assignment to the blank identifier.
func ignore(error) {}
