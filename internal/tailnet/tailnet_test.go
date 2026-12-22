package tailnet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const runningHeader = `"BackendState": "Running", "CurrentTailnet": {"MagicDNSEnabled": true},`

func TestNetworkIdentityWithoutMagicDNS(t *testing.T) {
	st, err := parse([]byte(`{"BackendState":"Running","CurrentTailnet":{
		"MagicDNSSuffix":"Work.ts.net.","StableID":"workID","MagicDNSEnabled":false}}`))
	if err != nil || st.Domain != "work.ts.net" || st.StableID != "workID" {
		t.Fatalf("expected a normalized network identity even with DNS disabled: %+v, %v", st, err)
	}
}

// box finds the box mybox, tagged tag:codebox, in raw, the output of
// 'tailscale status --json', excluding the machines exclude names.
func box(raw string, exclude ...string) (*Peer, error) {
	st, err := parse([]byte(raw))
	if err != nil {
		return nil, err
	}

	return st.Box("mybox", DefaultTag, exclude)
}

// address is box's address, or its error.
func address(raw string, exclude ...string) (string, error) {
	p, err := box(raw, exclude...)
	if err != nil {
		return "", err
	}

	return p.Address(), nil
}

func TestBox_FindsTheOnlineMachine(t *testing.T) {
	t.Parallel()

	p, err := box(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"ID": "n1", "HostName": "codebox-mybox", "DNSName": "codebox-mybox.tail1234.ts.net.",
			"Online": true, "TailscaleIPs": ["100.64.0.5", "fd7a:115c:a1e0::5"], "Tags": ["tag:codebox"],
			"sshHostKeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBgyX/WNfIc+5I4sVfVkdpWBzfOLhjDSxpSm4XSbF/4F"]},
		"nodekey:b": {"ID": "n2", "HostName": "laptop", "DNSName": "laptop.tail1234.ts.net.", "Online": true}
	}}`)
	if err != nil {
		t.Fatalf("Box: %v", err)
	}

	if p.ID != "n1" || p.Address() != "codebox-mybox.tail1234.ts.net" {
		t.Errorf("Box = %s at %q, want n1, at the MagicDNS name without the trailing dot", p.ID, p.Address())
	}

	keys, err := p.PublicKeys()
	if err != nil || len(keys) != 1 || keys[0].Type() != ssh.KeyAlgoED25519 {
		t.Errorf("PublicKeys = %v, %v; want the ed25519 key it advertises", keys, err)
	}
}

// TestBox_FindsARenamedMachine is the recreate case: the old machine still
// holds codebox-mybox, so the new box joined as codebox-mybox-1. The
// MagicDNS name codebox-mybox points at the dead machine.
func TestBox_FindsARenamedMachine(t *testing.T) {
	t.Parallel()

	addr, err := address(`{` + runningHeader + `"Peer": {
		"nodekey:old": {"ID": "old", "HostName": "codebox-mybox", "DNSName": "codebox-mybox.tail1234.ts.net.", "Online": false,
			"Tags": ["tag:codebox"]},
		"nodekey:new": {"ID": "new", "HostName": "codebox-mybox", "DNSName": "codebox-mybox-1.tail1234.ts.net.", "Online": true,
			"Tags": ["tag:codebox"]}
	}}`)
	if err != nil {
		t.Fatalf("Box: %v", err)
	}

	if addr != "codebox-mybox-1.tail1234.ts.net" {
		t.Errorf("address = %q, want the online machine's name", addr)
	}
}

// TestBox_ExcludesWhatACreateFoundBeforeIt covers a box rebuilt while its old
// VM's machine is still online, as it is until Tailscale notices it gone: the
// wait for the new VM excludes it, and so takes neither it, nor both, for
// the box.
func TestBox_ExcludesWhatACreateFoundBeforeIt(t *testing.T) {
	t.Parallel()

	const raw = `{` + runningHeader + `"Peer": {
		"nodekey:old": {"ID": "old", "HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true,
			"Tags": ["tag:codebox"]},
		"nodekey:new": {"ID": "new", "HostName": "codebox-mybox", "DNSName": "codebox-mybox-1.ts.net.", "Online": true,
			"Tags": ["tag:codebox"]}
	}}`

	if _, err := box(raw); !errors.Is(err, ErrAmbiguousPeer) {
		t.Errorf("Box = %v, want ErrAmbiguousPeer", err)
	}

	if p, err := box(raw, "old"); err != nil || p.ID != "new" {
		t.Errorf("Box excluding old = %v, %v; want new", p, err)
	}

	if _, err := box(raw, "old", "new"); !errors.Is(err, ErrPeerNotOnline) {
		t.Errorf("Box excluding both = %v, want ErrPeerNotOnline", err)
	}
}

// TestBox_RequiresTheTag: a machine with the box's hostname but not the box
// tag could be anyone's, and is not taken for the box; the error says what it
// carries, and what it would need.
func TestBox_RequiresTheTag(t *testing.T) {
	t.Parallel()

	_, err := box(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"ID": "a", "HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true,
			"Tags": ["tag:other"]}
	}}`)
	if !errors.Is(err, ErrUntagged) || !strings.Contains(err.Error(), "tag:other") ||
		!strings.Contains(err.Error(), "tag:codebox") {
		t.Errorf("error = %v, want ErrUntagged, naming both tags", err)
	}

	// A tagged machine besides it is the box's.
	p, err := box(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"ID": "a", "HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true},
		"nodekey:b": {"ID": "b", "HostName": "codebox-mybox", "DNSName": "codebox-mybox-1.ts.net.", "Online": true,
			"Tags": ["tag:codebox"]}
	}}`)
	if err != nil || p.ID != "b" {
		t.Errorf("Box = %v, %v; want the tagged machine", p, err)
	}
}

// TestTag: the box tag is tag:codebox, unless the environment names another.
func TestTag(t *testing.T) {
	t.Setenv(TagEnv, "")

	if got := Tag(); got != "tag:codebox" {
		t.Errorf("Tag() = %q, want tag:codebox", got)
	}

	t.Setenv(TagEnv, "tag:boxes")

	if got := Tag(); got != "tag:boxes" {
		t.Errorf("Tag() = %q, want the environment's", got)
	}
}

func TestBox_IgnoresExpiredMachines(t *testing.T) {
	t.Parallel()

	_, err := box(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"ID": "a", "HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true, "Expired": true,
			"Tags": ["tag:codebox"]}
	}}`)
	if !errors.Is(err, ErrPeerNotOnline) {
		t.Errorf("error = %v, want ErrPeerNotOnline", err)
	}
}

func TestBox_NoSuchMachine(t *testing.T) {
	t.Parallel()

	if _, err := box(`{` + runningHeader + `"Peer": {}}`); !errors.Is(err, ErrPeerNotOnline) {
		t.Errorf("error = %v, want ErrPeerNotOnline", err)
	}
}

// TestBox_RefusesAnAmbiguousName covers two machines claiming to be the box,
// both online: connecting to either would be a guess.
func TestBox_RefusesAnAmbiguousName(t *testing.T) {
	t.Parallel()

	_, err := box(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"ID": "a", "HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true,
			"Tags": ["tag:codebox"]},
		"nodekey:b": {"ID": "b", "HostName": "codebox-mybox", "DNSName": "codebox-mybox-1.ts.net.", "Online": true,
			"Tags": ["tag:codebox"]}
	}}`)
	if !errors.Is(err, ErrAmbiguousPeer) {
		t.Errorf("error = %v, want ErrAmbiguousPeer", err)
	}
}

func TestRead_RequiresARunningClient(t *testing.T) {
	t.Parallel()

	_, err := parse([]byte(`{"BackendState": "NeedsLogin", "Peer": {}}`))
	if !errors.Is(err, ErrNotRunning) {
		t.Errorf("error = %v, want ErrNotRunning", err)
	}
}

func TestBox_UsesTheIPWithoutMagicDNS(t *testing.T) {
	t.Parallel()

	addr, err := address(`{"BackendState": "Running", "CurrentTailnet": {"MagicDNSEnabled": false}, "Peer": {
		"nodekey:a": {"ID": "a", "HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true,
			"TailscaleIPs": ["100.64.0.5"], "Tags": ["tag:codebox"]}
	}}`)
	if err != nil {
		t.Fatalf("Box: %v", err)
	}

	if addr != "100.64.0.5" {
		t.Errorf("address = %q, want the Tailscale IP when MagicDNS is off", addr)
	}
}

// TestBox_PrefersIPv4WithoutMagicDNS: of a machine's Tailscale IPs, its IPv4
// address is used, whatever order they are listed in, and its IPv6 address
// only when it has no other.
func TestBox_PrefersIPv4WithoutMagicDNS(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ ips, want string }{
		{`["fd7a:115c:a1e0::5", "100.64.0.5"]`, "100.64.0.5"},
		{`["fd7a:115c:a1e0::5"]`, "fd7a:115c:a1e0::5"},
	} {
		addr, err := address(`{"BackendState": "Running", "CurrentTailnet": {"MagicDNSEnabled": false}, "Peer": {
			"nodekey:a": {"ID": "a", "HostName": "codebox-mybox", "Online": true, "TailscaleIPs": ` + tt.ips + `,
				"Tags": ["tag:codebox"]}
		}}`)
		if err != nil {
			t.Fatalf("Box with %s: %v", tt.ips, err)
		}

		if addr != tt.want {
			t.Errorf("address with %s = %q, want %q", tt.ips, addr, tt.want)
		}
	}
}

// TestBox_RejectsAMachineWithNoID: a machine's stable ID tells it from the
// box's other machines, so one that reports none is not used.
func TestBox_RejectsAMachineWithNoID(t *testing.T) {
	t.Parallel()

	_, err := box(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"HostName": "codebox-mybox", "DNSName": "codebox-mybox.ts.net.", "Online": true,
			"Tags": ["tag:codebox"]}
	}}`)
	if !errors.Is(err, ErrPeerNotOnline) || !strings.Contains(err.Error(), "node ID") {
		t.Errorf("error = %v, want the machine refused for its missing ID", err)
	}
}

// TestBox_RejectsAMachineWithNoAddress covers a peer entry with neither a
// MagicDNS name nor a Tailscale IP, which has no address to connect to.
func TestBox_RejectsAMachineWithNoAddress(t *testing.T) {
	t.Parallel()

	_, err := box(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"ID": "a", "HostName": "codebox-mybox", "Online": true, "Tags": ["tag:codebox"]}
	}}`)
	if !errors.Is(err, ErrPeerNotOnline) {
		t.Errorf("error = %v, want ErrPeerNotOnline", err)
	}
}

// TestPublicKeys_FailClosed: a machine whose host keys cannot all be read,
// or that advertises none, is not connected to, rather than connected to
// with whatever key it presents.
func TestPublicKeys_FailClosed(t *testing.T) {
	t.Parallel()

	for name, keys := range map[string][]string{
		"none":       nil,
		"unreadable": {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBgyX/WNfIc+5I4sVfVkdpWBzfOLhjDSxpSm4XSbF/4F", "ssh-rsa !!"},
	} {
		if _, err := (&Peer{HostName: "codebox-mybox", HostKeys: keys}).PublicKeys(); !errors.Is(err, ErrNoHostKeys) {
			t.Errorf("PublicKeys with %s = %v, want ErrNoHostKeys", name, err)
		}
	}
}

// TestNamesakes: every machine that has not expired with a box's hostname,
// tagged or not, online or not, is one a create of the box would be
// confused with.
func TestNamesakes(t *testing.T) {
	t.Parallel()

	st, err := parse([]byte(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"ID": "a", "HostName": "codebox-mybox", "Online": false},
		"nodekey:b": {"ID": "b", "HostName": "Codebox-Mybox", "Online": true, "Tags": ["tag:codebox"]},
		"nodekey:c": {"ID": "c", "HostName": "codebox-mybox", "Expired": true},
		"nodekey:d": {"ID": "d", "HostName": "codebox-other", "Online": true}
	}}`))
	if err != nil {
		t.Fatal(err)
	}

	var ids []string
	for _, p := range st.Namesakes("mybox") {
		ids = append(ids, p.ID)
	}

	if !slices.Equal(ids, []string{"a", "b"}) {
		t.Errorf("Namesakes = %v, want a and b", ids)
	}
}

// TestBoxes: the tagged machines that claim to be boxes, by box name, online
// or not, and nothing else.
func TestBoxes(t *testing.T) {
	t.Parallel()

	st, err := parse([]byte(`{` + runningHeader + `"Peer": {
		"nodekey:a": {"ID": "a", "HostName": "codebox-one", "Online": false, "Tags": ["tag:codebox"]},
		"nodekey:b": {"ID": "b", "HostName": "codebox-two", "Online": true, "Tags": ["tag:codebox", "tag:x"]},
		"nodekey:c": {"ID": "c", "HostName": "codebox-two", "Online": true, "Tags": ["tag:codebox"]},
		"nodekey:d": {"ID": "d", "HostName": "codebox-untagged", "Online": true},
		"nodekey:e": {"ID": "e", "HostName": "codebox-expired", "Expired": true, "Tags": ["tag:codebox"]},
		"nodekey:f": {"ID": "f", "HostName": "laptop", "Online": true, "Tags": ["tag:codebox"]},
		"nodekey:g": {"ID": "g", "HostName": "codebox-", "Online": true, "Tags": ["tag:codebox"]}
	}}`))
	if err != nil {
		t.Fatal(err)
	}

	boxes := st.Boxes(DefaultTag)
	if len(boxes) != 2 || len(boxes["one"]) != 1 || len(boxes["two"]) != 2 {
		t.Errorf("Boxes = %v, want one, and two's two machines", boxes)
	}
}

// TestRead_ReportsAMissingCLI runs the real lookup with an empty PATH and
// nothing where the Tailscale app would install the CLI, so the answer does
// not depend on whether the machine running the test has Tailscale.
func TestRead_ReportsAMissingCLI(t *testing.T) {
	t.Setenv("PATH", "")
	setFallbackCLI(t, filepath.Join(t.TempDir(), "Tailscale"))

	if _, err := Read(context.Background()); !errors.Is(err, ErrCLINotFound) {
		t.Errorf("error = %v, want ErrCLINotFound", err)
	}
}

// TestRead_RunsTheCLI covers where the CLI is found -- on PATH, or else
// where the Tailscale app installs it on macOS -- and what becomes of its
// output and its failures.
func TestRead_RunsTheCLI(t *testing.T) {
	const status = `{` + runningHeader + `"Peer": {"nodekey:a": {"ID": "a", "HostName": "codebox-mybox",
		"DNSName": "codebox-mybox.tail1234.ts.net.", "Online": true, "Tags": ["tag:codebox"]}}}`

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

			var addr string

			st, err := Read(context.Background())
			if err == nil {
				var p *Peer
				if p, err = st.Box("mybox", DefaultTag, nil); err == nil {
					addr = p.Address()
				}
			}

			if addr != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("Read = (%q, %v), want (%q, %v)", addr, err, tt.want, tt.wantErr)
			}
		})
	}
}

// TestRead_ACanceledLookupIsNotADisconnectedClient covers the CLI
// killed because ctx ended: that is the error, not ErrNotRunning.
func TestRead_ACanceledLookupIsNotADisconnectedClient(t *testing.T) {
	dir := t.TempDir()

	t.Setenv("PATH", dir)
	setFallbackCLI(t, "")
	writeScript(t, filepath.Join(dir, "tailscale"), "exit 1")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := Read(ctx); !errors.Is(err, context.Canceled) || errors.Is(err, ErrNotRunning) {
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
