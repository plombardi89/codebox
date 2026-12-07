package tailnet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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

// TestResolve_PrefersIPv4WithoutMagicDNS: of a machine's Tailscale IPs, its
// IPv4 address is used, whatever order they are listed in, and its IPv6
// address only when it has no other.
func TestResolve_PrefersIPv4WithoutMagicDNS(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ ips, want string }{
		{`["fd7a:115c:a1e0::5", "100.64.0.5"]`, "100.64.0.5"},
		{`["fd7a:115c:a1e0::5"]`, "fd7a:115c:a1e0::5"},
	} {
		addr, err := resolve([]byte(`{"BackendState": "Running", "CurrentTailnet": {"MagicDNSEnabled": false}, "Peer": {
			"nodekey:a": {"HostName": "codebox-mybox", "Online": true, "TailscaleIPs": `+tt.ips+`}
		}}`), "codebox-mybox")
		if err != nil {
			t.Fatalf("resolve with %s: %v", tt.ips, err)
		}

		if addr != tt.want {
			t.Errorf("address with %s = %q, want %q", tt.ips, addr, tt.want)
		}
	}
}

// TestResolve_ReportsAMissingCLI runs the real lookup with an empty PATH and
// nothing where the Tailscale app would install the CLI, so the answer does
// not depend on whether the machine running the test has Tailscale.
func TestResolve_ReportsAMissingCLI(t *testing.T) {
	t.Setenv("PATH", "")
	setFallbackCLI(t, filepath.Join(t.TempDir(), "Tailscale"))

	if _, err := Resolve(context.Background(), "codebox-mybox"); !errors.Is(err, ErrCLINotFound) {
		t.Errorf("error = %v, want ErrCLINotFound", err)
	}
}

// TestResolve_RunsTheCLI covers where the CLI is found -- on PATH, or else
// where the Tailscale app installs it on macOS -- and what becomes of its
// output and its failures.
func TestResolve_RunsTheCLI(t *testing.T) {
	const status = `{` + runningHeader + `"Peer": {"nodekey:a": {"HostName": "codebox-mybox",
		"DNSName": "codebox-mybox.tail1234.ts.net.", "Online": true}}}`

	running := "[ \"$*\" = 'status --json' ] || exit 2\nprintf '%s\\n' '" + status + "'"

	for name, tt := range map[string]struct {
		onPATH, fallback string // the scripts, or "" for none
		want             string
		wantErr          error
	}{
		"on PATH":                     {onPATH: running, want: "codebox-mybox.tail1234.ts.net"},
		"on PATH before the app's":    {onPATH: running, fallback: "exit 3", want: "codebox-mybox.tail1234.ts.net"},
		"where the app installs it":   {fallback: running, want: "codebox-mybox.tail1234.ts.net"},
		"failing, as when logged out": {onPATH: "echo 'failed to connect to local tailscaled' >&2; exit 1", wantErr: ErrNotRunning},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()

			t.Setenv("PATH", filepath.Join(dir, "bin"))
			setFallbackCLI(t, filepath.Join(dir, "Tailscale.app", "Tailscale"))

			if tt.onPATH != "" {
				writeScript(t, filepath.Join(dir, "bin", "tailscale"), tt.onPATH)
			}

			if tt.fallback != "" {
				writeScript(t, filepath.Join(dir, "Tailscale.app", "Tailscale"), tt.fallback)
			}

			addr, err := Resolve(context.Background(), "codebox-mybox")
			if addr != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("Resolve = (%q, %v), want (%q, %v)", addr, err, tt.want, tt.wantErr)
			}
		})
	}
}

// TestResolve_ACanceledLookupIsNotADisconnectedClient covers the CLI
// killed because ctx ended: that is the error, not ErrNotRunning.
func TestResolve_ACanceledLookupIsNotADisconnectedClient(t *testing.T) {
	dir := t.TempDir()

	t.Setenv("PATH", dir)
	setFallbackCLI(t, "")
	writeScript(t, filepath.Join(dir, "tailscale"), "exit 1")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := Resolve(ctx, "codebox-mybox"); !errors.Is(err, context.Canceled) || errors.Is(err, ErrNotRunning) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

// TestAppCLI covers where the Tailscale app installs the CLI: only macOS has
// such a place.
func TestAppCLI(t *testing.T) {
	t.Parallel()

	if got := appCLI("darwin"); got != macOSAppCLI {
		t.Errorf("appCLI(darwin) = %q, want %q", got, macOSAppCLI)
	}

	if got := appCLI("linux"); got != "" {
		t.Errorf("appCLI(linux) = %q, want none", got)
	}
}

// setFallbackCLI makes the lookup fall back to path, or to nothing if path
// is "", until t ends.
func setFallbackCLI(t *testing.T, path string) {
	t.Helper()

	saved := fallbackCLI
	fallbackCLI = path

	t.Cleanup(func() { fallbackCLI = saved })
}

// writeScript writes an executable shell script at path.
func writeScript(t *testing.T, path, script string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

// TestResolve_RejectsAMachineWithNoAddress covers a peer entry with neither a
// MagicDNS name nor a Tailscale IP, which has no address to connect to.
func TestResolve_RejectsAMachineWithNoAddress(t *testing.T) {
	t.Parallel()

	_, err := resolve([]byte(`{`+runningHeader+`"Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "Online": true}
	}}`), "codebox-mybox")
	if !errors.Is(err, ErrPeerNotOnline) {
		t.Errorf("error = %v, want ErrPeerNotOnline", err)
	}
}
