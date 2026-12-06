package tailnet

import (
	"context"
	"errors"
	"testing"
)

const runningHeader = `"BackendState": "Running", "CurrentTailnet": {"MagicDNSEnabled": true},`

func TestResolve_FindsTheOnlineMachine(t *testing.T) {
	t.Parallel()

	addr, err := resolve([]byte(`{`+runningHeader+`"Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox.tail1234.ts.net.",
			"Online": true, "TailscaleIPs": ["100.64.0.5", "fd7a:115c:a1e0::5"]},
		"nodekey:b": {"HostName": "laptop", "DNSName": "laptop.tail1234.ts.net.", "Online": true}
	}}`), "codebox-mybox")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	if addr != "codebox-mybox.tail1234.ts.net" {
		t.Errorf("address = %q, want the MagicDNS name without the trailing dot", addr)
	}
}

// TestResolve_FindsARenamedMachine is the recreate case: the old machine
// still holds codebox-mybox, so the new box joined as codebox-mybox-1. The
// MagicDNS name codebox-mybox points at the dead machine.
func TestResolve_FindsARenamedMachine(t *testing.T) {
	t.Parallel()

	addr, err := resolve([]byte(`{`+runningHeader+`"Peer": {
		"nodekey:old": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox.tail1234.ts.net.", "Online": false},
		"nodekey:new": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox-1.tail1234.ts.net.", "Online": true}
	}}`), "codebox-mybox")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	if addr != "codebox-mybox-1.tail1234.ts.net" {
		t.Errorf("address = %q, want the online machine's name", addr)
	}
}

func TestResolve_IgnoresExpiredMachines(t *testing.T) {
	t.Parallel()

	_, err := resolve([]byte(`{`+runningHeader+`"Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true, "Expired": true}
	}}`), "codebox-mybox")
	if !errors.Is(err, ErrPeerNotOnline) {
		t.Errorf("error = %v, want ErrPeerNotOnline", err)
	}
}

func TestResolve_NoSuchMachine(t *testing.T) {
	t.Parallel()

	if _, err := resolve([]byte(`{`+runningHeader+`"Peer": {}}`), "codebox-mybox"); !errors.Is(err, ErrPeerNotOnline) {
		t.Errorf("error = %v, want ErrPeerNotOnline", err)
	}
}

// TestResolve_RefusesAnAmbiguousName covers two people on one tailnet with a
// box of the same name: connecting to either would be a guess.
func TestResolve_RefusesAnAmbiguousName(t *testing.T) {
	t.Parallel()

	_, err := resolve([]byte(`{`+runningHeader+`"Peer": {
		"nodekey:a": {"HostName": "codebox-dev", "DNSName": "codebox-dev.ts.net.", "Online": true},
		"nodekey:b": {"HostName": "codebox-dev", "DNSName": "codebox-dev-1.ts.net.", "Online": true}
	}}`), "codebox-dev")
	if !errors.Is(err, ErrAmbiguousPeer) {
		t.Errorf("error = %v, want ErrAmbiguousPeer", err)
	}
}

func TestResolve_RequiresARunningClient(t *testing.T) {
	t.Parallel()

	_, err := resolve([]byte(`{"BackendState": "NeedsLogin", "Peer": {}}`), "codebox-mybox")
	if !errors.Is(err, ErrNotRunning) {
		t.Errorf("error = %v, want ErrNotRunning", err)
	}
}

func TestResolve_UsesTheIPWithoutMagicDNS(t *testing.T) {
	t.Parallel()

	addr, err := resolve([]byte(`{"BackendState": "Running", "CurrentTailnet": {"MagicDNSEnabled": false}, "Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true,
			"TailscaleIPs": ["100.64.0.5"]}
	}}`), "codebox-mybox")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	if addr != "100.64.0.5" {
		t.Errorf("address = %q, want the Tailscale IP when MagicDNS is off", addr)
	}
}

// TestResolve_ReportsAMissingCLI runs the real lookup with an empty PATH.
func TestResolve_ReportsAMissingCLI(t *testing.T) {
	t.Setenv("PATH", "")

	_, err := Resolve(context.Background(), "codebox-mybox")
	if err == nil {
		t.Fatal("Resolve succeeded without a tailscale command")
	}

	// On macOS the app bundle may provide the CLI even with an empty PATH.
	if !errors.Is(err, ErrCLINotFound) && !errors.Is(err, ErrNotRunning) {
		t.Errorf("error = %v, want ErrCLINotFound", err)
	}
}

// TestResolve_RejectsAMachineWithNoAddress covers a peer entry with neither a
// MagicDNS name nor a Tailscale IP, which produced the address "invalid IP".
func TestResolve_RejectsAMachineWithNoAddress(t *testing.T) {
	t.Parallel()

	_, err := resolve([]byte(`{`+runningHeader+`"Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "Online": true}
	}}`), "codebox-mybox")
	if !errors.Is(err, ErrPeerNotOnline) {
		t.Errorf("error = %v, want ErrPeerNotOnline", err)
	}
}
