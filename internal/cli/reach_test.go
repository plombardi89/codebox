package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// findAt returns a lookup of the box's machine that finds peer, but for the
// first misses calls, which find it not yet on the tailnet.
func findAt(peer *tailnet.Peer, misses int32) (func(context.Context) (*tailnet.Peer, error), *atomic.Int32) {
	var calls atomic.Int32

	return func(context.Context) (*tailnet.Peer, error) {
		if calls.Add(1) <= misses {
			return nil, tailnet.ErrPeerNotOnline
		}

		return peer, nil
	}, &calls
}

func TestWaitForSSH_RetriesUntilTheBoxIsFound(t *testing.T) {
	env := newTestEnv(t)
	srv, peer := env.readyMachine(t, "mybox", "n1")

	find, calls := findAt(peer, 2)

	got, err := waitForSSH(context.Background(), io.Discard, 5*time.Second, discardLog(), find)
	if err != nil {
		t.Fatalf("waitForSSH: %v", err)
	}

	if got.ID != "n1" || calls.Load() < 3 || !asReady(srv.Commands()) {
		t.Errorf("waitForSSH = %s after %d lookups, asking %q; want n1, ready, after retrying", got.ID,
			calls.Load(), srv.Commands())
	}
}

func TestWaitForSSH_StopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err := waitForSSH(ctx, io.Discard, time.Hour, discardLog(),
		func(context.Context) (*tailnet.Peer, error) { return nil, tailnet.ErrPeerNotOnline })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the context's", err)
	}

	if time.Since(start) > 2*time.Second {
		t.Error("waitForSSH did not stop promptly when its context ended")
	}
}

// TestWaitForSSH_RefusesAHostKeyTheTailnetDoesNotList covers something other
// than the box's machine answering at its address: its key is not one the
// tailnet says the machine has, and the wait ends at once, having run
// nothing on it.
func TestWaitForSSH_RefusesAHostKeyTheTailnetDoesNotList(t *testing.T) {
	env := newTestEnv(t)
	srv, peer := env.readyMachine(t, "mybox", "n1")
	peer.HostKeys = []string{authorizedKey(newHostKey(t).PublicKey())}

	start := time.Now()

	_, err := waitForSSH(context.Background(), io.Discard, time.Hour, discardLog(),
		func(context.Context) (*tailnet.Peer, error) { return peer, nil })
	if !errors.Is(err, errHostKeyNotListed) || time.Since(start) > 5*time.Second {
		t.Errorf("waitForSSH = %v, want errHostKeyNotListed at once", err)
	}

	if got := srv.Commands(); len(got) != 0 {
		t.Errorf("ran %q on whatever answered", got)
	}
}

// TestWaitForSSH_WaitsForTheMachinesHostKeys: a machine that has just
// joined may not advertise its host keys yet; it is waited for, and not
// connected to until it does.
func TestWaitForSSH_WaitsForTheMachinesHostKeys(t *testing.T) {
	env := newTestEnv(t)
	srv, peer := env.readyMachine(t, "mybox", "n1")

	keys := peer.HostKeys

	var calls atomic.Int32

	find := func(context.Context) (*tailnet.Peer, error) {
		p := *peer
		if calls.Add(1) <= 2 {
			p.HostKeys = nil
		} else {
			p.HostKeys = keys
		}

		return &p, nil
	}

	if _, err := waitForSSH(context.Background(), io.Discard, 5*time.Second, discardLog(), find); err != nil {
		t.Fatalf("waitForSSH: %v", err)
	}

	if calls.Load() < 3 || !asReady(srv.Commands()) {
		t.Errorf("ready after %d lookups, asking %q; want the keys waited for", calls.Load(), srv.Commands())
	}
}

// TestHostKeyAlgorithms: the box is asked for a key of a type its machine
// advertises, in OpenSSH's order of preference, so that it presents one that
// can be checked.
func TestHostKeyAlgorithms(t *testing.T) {
	ed := newHostKey(t).PublicKey()

	if got := hostKeyAlgorithms([]ssh.PublicKey{ed}); len(got) != 1 || got[0] != ssh.KeyAlgoED25519 {
		t.Errorf("hostKeyAlgorithms(ed25519) = %v", got)
	}

	if got := hostKeyAlgorithms(nil); len(got) != 0 {
		t.Errorf("hostKeyAlgorithms(none) = %v, want none", got)
	}
}

func TestUp_WaitFailureExplainsWhatToDo(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusDown)
	env.tailnet.fail(tailnet.ErrNotRunning)

	err := env.run("up", "mybox", "--wait", "50ms")
	if !errors.Is(err, tailnet.ErrNotRunning) || !strings.Contains(err.Error(), "connect it to the tailnet") ||
		!strings.Contains(err.Error(), "--wait 0") {
		t.Errorf("error = %v, want instructions to connect this machine or skip waiting", err)
	}

	if len(env.provider.upRequests) != 0 {
		t.Error("the box was started before checking the local Tailscale client")
	}
}

func TestSSH_WaitRequiresLocalTailscale(t *testing.T) {
	for _, cause := range []error{tailnet.ErrCLINotFound, tailnet.ErrNotRunning} {
		env := newTestEnv(t)
		env.tailnet.fail(cause)

		err := env.run("ssh", "mybox", "--manual", "--wait", "1m", "--timeout", "1s")
		if !errors.Is(err, cause) || env.tailnet.reads != 1 {
			t.Errorf("got %v after %d reads, want %v without retrying", err, env.tailnet.reads, cause)
		}
	}
}

// TestSSH_Manual prints the ssh command for the box's machine, as the tailnet
// has it -- one recreated, which joined as codebox-mybox-1, say -- through the
// box's entry in codebox's ssh_config, which is written for it, with its
// host keys.
func TestSSH_Manual(t *testing.T) {
	env := newTestEnv(t)

	peer := boxPeer("mybox", "n1")
	peer.DNSName = "codebox-mybox-1.tail.ts.net"
	env.tailnet.add(peer)

	if err := env.run("ssh", "mybox", "--manual"); err != nil {
		t.Fatalf("ssh --manual: %v", err)
	}

	alias := sshconfig.NodeAlias("mybox", "n1")
	knownHosts := sshconfig.KnownHostsPath(env.dataDir)

	want := "-F " + sshconfig.ConfigPath(env.dataDir) + " -o HostName=codebox-mybox-1.tail.ts.net " +
		"-o 'UserKnownHostsFile=\"" + knownHosts + "\"' -o GlobalKnownHostsFile=/dev/null " +
		"-o HostKeyAlias=" + alias + " -o StrictHostKeyChecking=yes " + alias + "\n"
	if !strings.HasSuffix(env.out.String(), want) {
		t.Errorf("output = %q, want it to end with %q", env.out, want)
	}

	entry, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
	if err != nil {
		t.Fatalf("reading ssh_config: %v", err)
	}

	for _, want := range []string{
		"Host codebox-mybox " + alias, "HostName codebox-mybox-1.tail.ts.net",
		"HostKeyAlias " + alias, "StrictHostKeyChecking yes",
	} {
		if !strings.Contains(string(entry), want) {
			t.Errorf("ssh_config = %q, want %q", entry, want)
		}
	}

	if hosts, err := os.ReadFile(knownHosts); err != nil ||
		string(hosts) != alias+" "+authorizedKey(testHostKey.PublicKey())+"\n" {
		t.Errorf("known_hosts = %q (%v), want the machine's key, under its node alias", hosts, err)
	}
}

// TestSSH_RefusesAMachineWithoutHostKeys: a machine that advertises no host
// key that can be read could not be checked, and is not connected to.
func TestSSH_RefusesAMachineWithoutHostKeys(t *testing.T) {
	env := newTestEnv(t)

	peer := boxPeer("mybox", "n1")
	peer.HostKeys = nil
	env.tailnet.add(peer)

	if err := env.run("ssh", "mybox", "--manual"); !errors.Is(err, tailnet.ErrNoHostKeys) {
		t.Errorf("ssh --manual = %v, want ErrNoHostKeys", err)
	}

	if _, err := os.Stat(sshconfig.ConfigPath(env.dataDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ssh_config was written (stat error %v)", err)
	}
}

// TestDestroyingABox_RunsNothingOnIt: 'rm' and 'up --recreate' leave a
// running box on the tailnet until its VM is destroyed. Logged out first, a
// box whose destroy then failed -- a credential that may read but not
// delete, a resource lock -- would be left running with no way in: off the
// tailnet, behind a firewall that denies everything.
func TestDestroyingABox_RunsNothingOnIt(t *testing.T) {
	for name, tt := range map[string]struct {
		args  []string
		setup func(f *fakeProvider)
	}{
		"rm": {
			args:  []string{"rm", "mybox", "--yes"},
			setup: func(f *fakeProvider) { f.err = errFakeProvider },
		},
		"up --recreate": {
			args:  []string{"up", "mybox", "--recreate", "--yes", "--wait", "0"},
			setup: func(f *fakeProvider) { f.destroyErr = errFakeProvider },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			env := newTestEnv(t)
			env.provider.addBox("mybox", provider.StatusUp)
			srv := env.readyBox(t, "mybox", "n1")

			tt.setup(env.provider)

			if err := env.run(tt.args...); !errors.Is(err, errFakeProvider) {
				t.Fatalf("%v: error = %v, want the failed destroy", tt.args, err)
			}

			if got := srv.Commands(); len(got) != 0 {
				t.Errorf("%v ran %q on the box", tt.args, got)
			}
		})
	}
}
