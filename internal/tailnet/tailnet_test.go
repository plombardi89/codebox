package tailnet_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/tailnet"
)

func resolverFor(status string) *tailnet.Resolver {
	return &tailnet.Resolver{Status: func(context.Context) ([]byte, error) {
		return []byte(status), nil
	}}
}

const runningHeader = `"BackendState": "Running", "CurrentTailnet": {"MagicDNSEnabled": true},`

func TestResolve_FindsTheOnlineMachine(t *testing.T) {
	t.Parallel()

	r := resolverFor(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox.tail1234.ts.net.",
			"Online": true, "TailscaleIPs": ["100.64.0.5", "fd7a:115c:a1e0::5"]},
		"nodekey:b": {"HostName": "laptop", "DNSName": "laptop.tail1234.ts.net.", "Online": true}
	}}`)

	peer, err := r.Resolve(context.Background(), "codebox-mybox")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if peer.Address != "codebox-mybox.tail1234.ts.net" {
		t.Errorf("Address = %q, want the MagicDNS name without the trailing dot", peer.Address)
	}

	if peer.IP.String() != "100.64.0.5" {
		t.Errorf("IP = %s, want the first Tailscale address", peer.IP)
	}
}

// TestResolve_FindsARenamedMachine is the recreate case: the old machine
// still holds codebox-mybox, so the new box joined as codebox-mybox-1. The
// MagicDNS name codebox-mybox points at the dead machine.
func TestResolve_FindsARenamedMachine(t *testing.T) {
	t.Parallel()

	r := resolverFor(`{` + runningHeader + `"Peer": {
		"nodekey:old": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox.tail1234.ts.net.", "Online": false},
		"nodekey:new": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox-1.tail1234.ts.net.", "Online": true}
	}}`)

	peer, err := r.Resolve(context.Background(), "codebox-mybox")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if peer.Address != "codebox-mybox-1.tail1234.ts.net" {
		t.Errorf("Address = %q, want the online machine's name", peer.Address)
	}
}

func TestResolve_IgnoresExpiredMachines(t *testing.T) {
	t.Parallel()

	r := resolverFor(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true, "Expired": true}
	}}`)

	_, err := r.Resolve(context.Background(), "codebox-mybox")
	if !errors.Is(err, tailnet.ErrPeerNotOnline) {
		t.Fatalf("error = %v, want ErrPeerNotOnline", err)
	}

	if !strings.Contains(err.Error(), "1 offline or expired") {
		t.Errorf("error = %q, want it to mention the inactive machine", err)
	}
}

func TestResolve_NoSuchMachine(t *testing.T) {
	t.Parallel()

	r := resolverFor(`{` + runningHeader + `"Peer": {}}`)

	if _, err := r.Resolve(context.Background(), "codebox-mybox"); !errors.Is(err, tailnet.ErrPeerNotOnline) {
		t.Errorf("error = %v, want ErrPeerNotOnline", err)
	}
}

// TestResolve_RefusesAnAmbiguousName covers two people on one tailnet with a
// box of the same name: connecting to either would be a guess.
func TestResolve_RefusesAnAmbiguousName(t *testing.T) {
	t.Parallel()

	r := resolverFor(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"HostName": "codebox-dev", "DNSName": "codebox-dev.ts.net.", "Online": true},
		"nodekey:b": {"HostName": "codebox-dev", "DNSName": "codebox-dev-1.ts.net.", "Online": true}
	}}`)

	_, err := r.Resolve(context.Background(), "codebox-dev")
	if !errors.Is(err, tailnet.ErrAmbiguousPeer) {
		t.Errorf("error = %v, want ErrAmbiguousPeer", err)
	}
}

func TestResolve_RequiresARunningClient(t *testing.T) {
	t.Parallel()

	r := resolverFor(`{"BackendState": "NeedsLogin", "Peer": {}}`)

	if _, err := r.Resolve(context.Background(), "codebox-mybox"); !errors.Is(err, tailnet.ErrNotRunning) {
		t.Errorf("error = %v, want ErrNotRunning", err)
	}
}

func TestResolve_UsesTheIPWithoutMagicDNS(t *testing.T) {
	t.Parallel()

	r := resolverFor(`{"BackendState": "Running", "CurrentTailnet": {"MagicDNSEnabled": false}, "Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true,
			"TailscaleIPs": ["100.64.0.5"]}
	}}`)

	peer, err := r.Resolve(context.Background(), "codebox-mybox")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if peer.Address != "100.64.0.5" {
		t.Errorf("Address = %q, want the Tailscale IP when MagicDNS is off", peer.Address)
	}
}

func TestResolve_PropagatesStatusFailures(t *testing.T) {
	t.Parallel()

	r := &tailnet.Resolver{Status: func(context.Context) ([]byte, error) {
		return nil, tailnet.ErrCLINotFound
	}}

	if _, err := r.Resolve(context.Background(), "codebox-mybox"); !errors.Is(err, tailnet.ErrCLINotFound) {
		t.Errorf("error = %v, want ErrCLINotFound", err)
	}
}

func TestResolve_RejectsMalformedOutput(t *testing.T) {
	t.Parallel()

	if _, err := resolverFor("not json").Resolve(context.Background(), "codebox-mybox"); err == nil {
		t.Error("Resolve accepted malformed status output")
	}
}

// TestNewResolver_ReportsAMissingCLI runs the real lookup with an empty PATH.
func TestNewResolver_ReportsAMissingCLI(t *testing.T) {
	t.Setenv("PATH", "")

	_, err := tailnet.NewResolver().Resolve(context.Background(), "codebox-mybox")
	if err == nil {
		t.Fatal("Resolve succeeded without a tailscale command")
	}

	// On macOS the app bundle may provide the CLI even with an empty PATH.
	if !errors.Is(err, tailnet.ErrCLINotFound) && !errors.Is(err, tailnet.ErrNotRunning) {
		t.Errorf("error = %v, want ErrCLINotFound", err)
	}
}

// TestResolve_RejectsAMachineWithNoAddress covers a peer entry with neither a
// MagicDNS name nor a Tailscale IP, which produced the address "invalid IP".
func TestResolve_RejectsAMachineWithNoAddress(t *testing.T) {
	t.Parallel()

	r := resolverFor(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "Online": true}
	}}`)

	if _, err := r.Resolve(context.Background(), "codebox-mybox"); !errors.Is(err, tailnet.ErrPeerNotOnline) {
		t.Errorf("error = %v, want ErrPeerNotOnline", err)
	}
}
