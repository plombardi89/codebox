// Package publicip discovers the caller's own public IP address.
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
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// lookupTimeout bounds the whole discovery attempt, including fallbacks.
const lookupTimeout = 10 * time.Second

// maxResponseBytes caps how much of a response is read. These endpoints return
// a single address, so anything larger is a misbehaving or hostile server.
const maxResponseBytes = 64

// resolvers are queried in order until one succeeds.
//
// Several independent providers are listed because this runs at the moment a
// user is trying to recover access to a box, which is the worst possible time
// for a single third party to be unreachable.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var resolvers = []string{
	"https://api.ipify.org",
	"https://ifconfig.me/ip",
	"https://icanhazip.com",
}

// Detect returns the caller's public IPv4 or IPv6 address.
func Detect(ctx context.Context, client *http.Client) (netip.Addr, error) {
	if client == nil {
		client = &http.Client{Timeout: lookupTimeout}
	}

	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	var errs []error

	for _, url := range resolvers {
		addr, err := query(ctx, client, url)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", url, err))
			continue
		}

		return addr, nil
	}

	return netip.Addr{}, fmt.Errorf(
		"could not determine this machine's public IP address; pass the CIDR explicitly: %w",
		errors.Join(errs...),
	)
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
		_, copyErr := io.Copy(io.Discard, resp.Body)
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

	return addr, nil
}

// ignore deliberately discards an error that cannot affect the outcome.
// It exists so that discarding is explicit and greppable rather than a bare
// assignment to the blank identifier.
func ignore(error) {}
