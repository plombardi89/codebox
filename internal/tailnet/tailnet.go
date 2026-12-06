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

// Peer is a machine found on the tailnet.
type Peer struct {
	// Address is what to connect to: the machine's MagicDNS name, or its
	// Tailscale IP when MagicDNS is disabled on the tailnet.
	Address string

	// DNSName is the fully qualified MagicDNS name, without a trailing dot.
	DNSName string

	// IP is the machine's first Tailscale address.
	IP netip.Addr
}

// StatusFunc returns the output of 'tailscale status --json'.
type StatusFunc func(ctx context.Context) ([]byte, error)

// Resolver looks machines up through the local Tailscale client.
type Resolver struct {
	Status StatusFunc
}

// NewResolver returns a Resolver that runs the local tailscale command.
func NewResolver() *Resolver {
	return &Resolver{Status: cliStatus}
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

// Resolve returns the single online machine whose requested hostname is
// hostname.
func (r *Resolver) Resolve(ctx context.Context, hostname string) (Peer, error) {
	raw, err := r.Status(ctx)
	if err != nil {
		return Peer{}, err
	}

	var st status
	if err := json.Unmarshal(raw, &st); err != nil {
		return Peer{}, fmt.Errorf("parsing 'tailscale status --json': %w", err)
	}

	if st.BackendState != "Running" {
		return Peer{}, fmt.Errorf("%w (state %q)", ErrNotRunning, st.BackendState)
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
			return Peer{}, fmt.Errorf("%w: %s (%d offline or expired machine(s) have it)", ErrPeerNotOnline, hostname, inactive)
		}

		return Peer{}, fmt.Errorf("%w: %s", ErrPeerNotOnline, hostname)

	case 1:
		peer := peerFrom(online[0], st.CurrentTailnet == nil || st.CurrentTailnet.MagicDNSEnabled)
		if peer.Address == "" {
			return Peer{}, fmt.Errorf("%w: %s reports no address", ErrPeerNotOnline, hostname)
		}

		return peer, nil

	default:
		names := make([]string, 0, len(online))
		for _, p := range online {
			names = append(names, strings.TrimSuffix(p.DNSName, "."))
		}

		return Peer{}, fmt.Errorf("%w: %s is reported by %s", ErrAmbiguousPeer, hostname, strings.Join(names, ", "))
	}
}

func peerFrom(p *peerStatus, magicDNS bool) Peer {
	peer := Peer{DNSName: strings.TrimSuffix(p.DNSName, ".")}

	if len(p.TailscaleIPs) > 0 {
		peer.IP = p.TailscaleIPs[0]
	}

	switch {
	case magicDNS && peer.DNSName != "":
		peer.Address = peer.DNSName
	case peer.IP.IsValid():
		peer.Address = peer.IP.String()
	}

	return peer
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
		// A cancelled lookup is not a disconnected client.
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

	if runtime.GOOS == "darwin" {
		if _, err := os.Stat(macOSAppCLI); err == nil {
			return macOSAppCLI, nil
		}
	}

	return "", ErrCLINotFound
}
