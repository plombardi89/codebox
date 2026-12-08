// Package tailnet finds a box's machine on the local machine's tailnet.
//
// A box joins the tailnet asking for the hostname codebox-<name>, but that is
// not necessarily the name it gets. Tailscale keeps machine names unique, and
// a machine that has gone away keeps its name -- for up to an hour if it was
// ephemeral, and indefinitely otherwise, since logging out does not release
// it. A recreated box therefore often joins as codebox-<name>-1, and the
// MagicDNS name codebox-<name> keeps pointing at its dead predecessor.
//
// The requested hostname is preserved, though, so the box can be found by
// asking the local Tailscale client which online machine reports it.
package tailnet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Errors returned by Resolve.
var (
	// ErrCLINotFound means the tailscale command is not installed here.
	ErrCLINotFound = errors.New("the tailscale command was not found")

	// ErrNotRunning means this machine is not connected to a tailnet.
	ErrNotRunning = errors.New("this machine is not connected to Tailscale")

	// ErrPeerNotOnline means no online machine reports the hostname.
	ErrPeerNotOnline = errors.New("no online machine on the tailnet has this hostname")

	// ErrAmbiguousPeer means several online machines report the hostname,
	// as when two people's boxes share a name on one tailnet.
	ErrAmbiguousPeer = errors.New("more than one online machine on the tailnet has this hostname")
)

// macOSAppCLI is where the Mac App Store and standalone apps install the CLI,
// which is not on PATH by default.
const macOSAppCLI = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"

// fallbackCLI is where to look for the CLI when it is not on PATH, or "" for
// nowhere. Tests replace it, so that what they find does not depend on
// whether the machine running them has the Tailscale app.
//
//nolint:gochecknoglobals // A seam for tests.
var fallbackCLI = appCLI(runtime.GOOS)

// appCLI returns where the Tailscale app installs the CLI on goos, or "" if
// it installs none off PATH there.
func appCLI(goos string) string {
	if goos == "darwin" {
		return macOSAppCLI
	}

	return ""
}

// status is the subset of 'tailscale status --json' codebox reads.
type status struct {
	BackendState   string
	Peer           map[string]*peerStatus
	CurrentTailnet *struct {
		MagicDNSEnabled bool
	}
}

type peerStatus struct {
	HostName     string
	DNSName      string
	Online       bool
	Expired      bool
	TailscaleIPs []netip.Addr
}

// Resolve returns the address of the single online machine whose requested
// hostname is hostname: its MagicDNS name, or its Tailscale IP when MagicDNS
// is disabled on the tailnet.
func Resolve(ctx context.Context, hostname string) (string, error) {
	raw, err := cliStatus(ctx)
	if err != nil {
		return "", err
	}

	return resolve(raw, hostname)
}

// resolve finds hostname in raw, the output of 'tailscale status --json'.
func resolve(raw []byte, hostname string) (string, error) {
	var st status
	if err := json.Unmarshal(raw, &st); err != nil {
		return "", fmt.Errorf("parsing 'tailscale status --json': %w", err)
	}

	if st.BackendState != "Running" {
		return "", fmt.Errorf("%w (state %q)", ErrNotRunning, st.BackendState)
	}

	var (
		online   []*peerStatus
		inactive int
	)

	for _, p := range st.Peer {
		if p == nil || !strings.EqualFold(p.HostName, hostname) {
			continue
		}

		if !p.Online || p.Expired {
			inactive++
			continue
		}

		online = append(online, p)
	}

	switch len(online) {
	case 0:
		if inactive > 0 {
			return "", fmt.Errorf("%w: %s (%d offline or expired machine(s) have it)", ErrPeerNotOnline, hostname, inactive)
		}

		return "", fmt.Errorf("%w: %s", ErrPeerNotOnline, hostname)

	case 1:
		addr := address(online[0], st.CurrentTailnet == nil || st.CurrentTailnet.MagicDNSEnabled)
		if addr == "" {
			return "", fmt.Errorf("%w: %s reports no address", ErrPeerNotOnline, hostname)
		}

		return addr, nil

	default:
		names := make([]string, 0, len(online))
		for _, p := range online {
			names = append(names, strings.TrimSuffix(p.DNSName, "."))
		}

		return "", fmt.Errorf("%w: %s is reported by %s", ErrAmbiguousPeer, hostname, strings.Join(names, ", "))
	}
}

// address returns what to connect to a machine at, or "" if it reports
// neither a MagicDNS name nor a Tailscale IP. Of its IPs, its IPv4 address is
// preferred: a box may run Tailscale with an MTU too small for IPv6.
func address(p *peerStatus, magicDNS bool) string {
	if name := strings.TrimSuffix(p.DNSName, "."); magicDNS && name != "" {
		return name
	}

	var found netip.Addr

	for _, ip := range p.TailscaleIPs {
		if ip.Is4() {
			return ip.String()
		}

		if !found.IsValid() {
			found = ip
		}
	}

	if found.IsValid() {
		return found.String()
	}

	return ""
}

// cliStatus runs 'tailscale status --json'.
func cliStatus(ctx context.Context) ([]byte, error) {
	bin, err := findCLI()
	if err != nil {
		return nil, err
	}

	var stderr bytes.Buffer

	// G204: bin comes from exec.LookPath or a fixed path, with fixed arguments.
	cmd := exec.CommandContext(ctx, bin, "status", "--json") //nolint:gosec // See note above.
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		// A canceled lookup is not a disconnected client.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}

		return nil, fmt.Errorf("%w: 'tailscale status' failed: %w: %s",
			ErrNotRunning, err, strings.TrimSpace(stderr.String()))
	}

	return out, nil
}

func findCLI() (string, error) {
	if bin, err := exec.LookPath("tailscale"); err == nil {
		return bin, nil
	}

	if fallbackCLI != "" {
		if _, err := os.Stat(fallbackCLI); err == nil {
			return fallbackCLI, nil
		}
	}

	return "", ErrCLINotFound
}
