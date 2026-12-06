package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/state"
)

// knownHostsPath is where mybox's host key is pinned.
func knownHostsPath(env *testEnv) string {
	return hostkey.Path(datadir.SSHDir(env.dataDir, "mybox"))
}

// pinnedLine is the known_hosts line pinning key for mybox.
func pinnedLine(key ssh.PublicKey) string {
	return knownhosts.Line([]string{"codebox-mybox"}, key) + "\n"
}

// pin pins key as mybox's host key.
func pin(t *testing.T, env *testEnv, key ssh.PublicKey) {
	t.Helper()

	if err := hostkey.Pin(datadir.SSHDir(env.dataDir, "mybox"), "mybox", key); err != nil {
		t.Fatalf("pinning: %v", err)
	}
}

// readKnownHosts returns mybox's known_hosts file, or "" if there is none.
func readKnownHosts(t *testing.T, env *testEnv) string {
	t.Helper()

	data, err := os.ReadFile(knownHostsPath(env))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reading known_hosts: %v", err)
	}

	return string(data)
}

// reachAt127 stubs the tailnet lookup to find the box on 127.0.0.1, where
// test SSH servers listen.
func reachAt127(t *testing.T) {
	t.Helper()

	stubTailnet(t, func(context.Context, string) (string, error) { return "127.0.0.1", nil })
}

// TestUp_PinsTheHostKeyOnFirstContact: the key the box presents when 'up'
// first reaches it is recorded, owner-only, under the box's alias.
func TestUp_PinsTheHostKeyOnFirstContact(t *testing.T) {
	fastPolling(t)
	reachAt127(t)

	env := newTestEnv(t)
	hostKey := newHostKey(t)
	newProbeBoxWithHostKey(t, env, hostKey)

	if err := env.run("up", "mybox", "--wait", "5s"); err != nil {
		t.Fatalf("up: %v", err)
	}

	info, err := os.Stat(knownHostsPath(env))
	if err != nil {
		t.Fatalf("stat known_hosts: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("known_hosts perm = %04o, want 0600", perm)
	}

	if got, want := readKnownHosts(t, env), pinnedLine(hostKey.PublicKey()); got != want {
		t.Errorf("known_hosts = %q, want %q", got, want)
	}
}

// TestUp_RefusesAChangedHostKey covers something other than the box
// answering at its address. 'up' fails at once, explaining what it means,
// and records nothing about the impostor: not its address, not an SSH alias
// pointing at it, not its key.
func TestUp_RefusesAChangedHostKey(t *testing.T) {
	fastPolling(t)
	reachAt127(t)

	env := newTestEnv(t)
	newProbeBoxWithHostKey(t, env, newHostKey(t))

	pin(t, env, newHostKey(t).PublicKey())
	before := readKnownHosts(t, env)

	start := time.Now()

	err := env.run("up", "mybox", "--wait", "1m")
	if !errors.Is(err, hostkey.ErrMismatch) {
		t.Fatalf("up error = %v, want ErrMismatch", err)
	}

	if time.Since(start) > 30*time.Second {
		t.Error("up kept retrying a box that presents another host key")
	}

	for _, want := range []string{knownHostsPath(env), "codebox up mybox --recreate", "intercepting"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to mention %q", err, want)
		}
	}

	// The box is not unreachable: the advice for that does not apply.
	if strings.Contains(err.Error(), "firewall allow") {
		t.Errorf("error = %q, suggests the break-glass path", err)
	}

	if got := readKnownHosts(t, env); got != before {
		t.Errorf("known_hosts = %q, want the pinned key kept: %q", got, before)
	}

	if st := loadState(t, env, "mybox"); st.TailscaleHost != "" {
		t.Errorf("TailscaleHost = %q, recorded for a box presenting another key", st.TailscaleHost)
	}

	if config, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); strings.Contains(string(config), "Host ") {
		t.Errorf("ssh_config = %q, pointed at a box presenting another key", config)
	}
}

// TestUp_RecreateResetsThePinnedHostKey: a rebuilt VM has a key of its own,
// which is accepted, and pinned in place of its predecessor's.
func TestUp_RecreateResetsThePinnedHostKey(t *testing.T) {
	fastPolling(t)
	reachAt127(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	env := newTestEnv(t)
	newKey := newHostKey(t)
	newProbeBoxWithHostKey(t, env, newKey)

	pin(t, env, newHostKey(t).PublicKey())

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "5s"); err != nil {
		t.Fatalf("up --recreate: %v", err)
	}

	if got, want := readKnownHosts(t, env), pinnedLine(newKey.PublicKey()); got != want {
		t.Errorf("known_hosts = %q, want only the new VM's key: %q", got, want)
	}
}

// TestUp_PinnedHostKeyIsResetOnlyForANewVM: the key is forgotten whenever the
// box gets a new VM, and only then. A VM that could not be destroyed is still
// the box, as is one that is merely started again.
func TestUp_PinnedHostKeyIsResetOnlyForANewVM(t *testing.T) {
	deleted := tailnetBox(state.StatusDeleted)
	deleted.ProviderData = nil

	for name, tt := range map[string]struct {
		box       *state.Box
		args      []string
		setup     func(f *fakeProvider)
		wantReset bool
		wantErr   bool
	}{
		"resume": {box: tailnetBox(state.StatusDown), args: []string{"up", "mybox"}},
		"a VM deleted outside codebox": {
			box: tailnetBox(state.StatusUp), args: []string{"up", "mybox"},
			setup: func(f *fakeProvider) { f.vmMissing = true }, wantReset: true,
		},
		"recreate": {box: tailnetBox(state.StatusUp), args: []string{"up", "mybox", "--recreate", "--yes"}, wantReset: true},
		"recreate whose VM was not destroyed": {
			box: tailnetBox(state.StatusUp), args: []string{"up", "mybox", "--recreate", "--yes"},
			setup: func(f *fakeProvider) { f.destroyErr = errFakeProvider }, wantErr: true,
		},
		"a box deleted with --keep-local": {box: deleted, args: []string{"up", "mybox"}, wantReset: true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
			writeExistingBox(t, env, tt.box)

			if tt.setup != nil {
				tt.setup(env.provider)
			}

			pin(t, env, newHostKey(t).PublicKey())
			before := readKnownHosts(t, env)

			if err := env.run(append(tt.args, "--wait", "0")...); (err != nil) != tt.wantErr {
				t.Fatalf("%v: error = %v, want error %v", tt.args, err, tt.wantErr)
			}

			switch got := readKnownHosts(t, env); {
			case tt.wantReset && got != "":
				t.Errorf("known_hosts = %q, want the key forgotten for the new VM", got)
			case !tt.wantReset && got != before:
				t.Errorf("known_hosts = %q, want the pinned key kept: %q", got, before)
			}
		})
	}
}

// TestRm_KeepLocalResetsThePinnedHostKey: the VM is gone, and whichever one
// 'up' creates next has a key of its own.
func TestRm_KeepLocalResetsThePinnedHostKey(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusDown))
	pin(t, env, newHostKey(t).PublicKey())

	if err := env.run("rm", "mybox", "--yes", "--keep-local"); err != nil {
		t.Fatalf("rm --keep-local: %v", err)
	}

	if got := readKnownHosts(t, env); got != "" {
		t.Errorf("known_hosts = %q, want the deleted VM's key forgotten", got)
	}
}

// TestConnectAddress_PinsTheHostKey: 'ssh --wait' and 'opencode --wait'
// check the key the box presents as 'up' does, and pin it if none is.
func TestConnectAddress_PinsTheHostKey(t *testing.T) {
	for _, public := range []bool{false, true} {
		name := "tailnet"
		if public {
			name = "--public"
		}

		t.Run(name, func(t *testing.T) {
			fastPolling(t)
			reachAt127(t)

			env := newTestEnv(t)
			hostKey := newHostKey(t)
			box := newProbeBoxWithHostKey(t, env, hostKey)
			box.IP = "127.0.0.1"
			env.writeBox(t, box)

			cmd := env.root
			cmd.SetContext(context.Background())

			if _, err := connectAddress(cmd, env.dataDir, box, 5*time.Second, public, discardLog()); err != nil {
				t.Fatalf("connectAddress: %v", err)
			}

			if got, want := readKnownHosts(t, env), pinnedLine(hostKey.PublicKey()); got != want {
				t.Errorf("known_hosts = %q, want %q", got, want)
			}

			// Once pinned, another key is refused, on the break-glass path
			// too, with the explanation rather than advice about the network.
			box.SSHPort = startSSHServer(t, datadir.SSHDir(env.dataDir, "mybox")).port

			_, err := connectAddress(cmd, env.dataDir, box, 5*time.Second, public, discardLog())
			if !errors.Is(err, hostkey.ErrMismatch) {
				t.Fatalf("connectAddress = %v, want ErrMismatch", err)
			}

			if strings.Contains(err.Error(), "firewall") {
				t.Errorf("error = %q, blames the firewall", err)
			}
		})
	}
}

// TestConnectAddress_DoesNotPinTheKeyOfAChangedBox: rebuilt while 'ssh
// --wait' waited, the box has had its pin reset, and the key seen may be its
// predecessor's. It is not pinned, and the address it answered at is not
// returned to connect to -- whether or not a key was pinned before.
func TestConnectAddress_DoesNotPinTheKeyOfAChangedBox(t *testing.T) {
	for name, pinned := range map[string]bool{"no key pinned": false, "a key pinned": true} {
		t.Run(name, func(t *testing.T) {
			fastPolling(t)

			env := newTestEnv(t)
			hostKey := newHostKey(t)
			box := newProbeBoxWithHostKey(t, env, hostKey)

			if pinned {
				pin(t, env, hostKey.PublicKey())
			}

			var once sync.Once

			stubTailnet(t, func(context.Context, string) (string, error) {
				once.Do(func() {
					st := loadState(t, env, "mybox")
					st.VMID = "vm-2"
					env.writeBox(t, st)
				})

				return "127.0.0.1", nil
			})

			cmd := env.root
			cmd.SetContext(context.Background())

			host, err := connectAddress(cmd, env.dataDir, box, 5*time.Second, false, discardLog())
			if !errors.Is(err, errVMChanged) || host != "" {
				t.Fatalf("connectAddress = (%q, %v), want errVMChanged and no address", host, err)
			}

			if got := readKnownHosts(t, env); !pinned && got != "" {
				t.Errorf("known_hosts = %q, pinned for a box rebuilt during the wait", got)
			}
		})
	}
}

// TestPinProbedHostKey_WaitsForTheLock: the key is written under the box's
// lock, never while another command holds it.
func TestPinProbedHostKey_WaitsForTheLock(t *testing.T) {
	env := newTestEnvWithBox(t)
	box := loadState(t, env, "mybox")
	key := newHostKey(t).PublicKey()

	unlock, err := state.LockBox(env.dataDir, "mybox")
	if err != nil {
		t.Fatalf("locking: %v", err)
	}

	done := make(chan error, 1)

	go func() { done <- checkProbedVM(env.dataDir, box, key, discardLog()) }()

	select {
	case err := <-done:
		t.Fatalf("checkProbedVM returned (%v) while another command held the lock", err)
	case <-time.After(200 * time.Millisecond):
	}

	if got := readKnownHosts(t, env); got != "" {
		t.Fatalf("known_hosts = %q, written without the lock", got)
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlocking: %v", err)
	}

	if err := <-done; err != nil {
		t.Fatalf("checkProbedVM: %v", err)
	}

	if got, want := readKnownHosts(t, env), pinnedLine(key); got != want {
		t.Errorf("known_hosts = %q, want %q", got, want)
	}
}

// TestLogoutTailnetOverSSH_ChecksThePinnedKey: the logout goes only to the
// box. With nothing pinned it goes ahead, and pins nothing: the VM is about
// to be destroyed.
func TestLogoutTailnetOverSSH_ChecksThePinnedKey(t *testing.T) {
	for name, tt := range map[string]struct {
		pinned     string // "box", "other" or nothing
		wantLogout bool
	}{
		"the box's key pinned": {pinned: "box", wantLogout: true},
		"another key pinned":   {pinned: "other"},
		"nothing pinned":       {wantLogout: true},
	} {
		t.Run(name, func(t *testing.T) {
			fastLogout(t)
			reachAt127(t)

			st, sshDir, srv := logoutBox(t)

			var key ssh.PublicKey

			switch tt.pinned {
			case "box":
				key = srv.hostKey
			case "other":
				key = newHostKey(t).PublicKey()
			}

			if key != nil {
				if err := hostkey.Pin(sshDir, "mybox", key); err != nil {
					t.Fatalf("pinning: %v", err)
				}
			}

			before, _ := os.ReadFile(hostkey.Path(sshDir))

			err := logoutTailnetOverSSH(context.Background(), st, sshDir, discardLog())

			if got := srv.Commands(); (len(got) == 1) != tt.wantLogout {
				t.Errorf("commands run = %v (error %v), want a logout: %v", got, err, tt.wantLogout)
			}

			if !tt.wantLogout && !errors.Is(err, hostkey.ErrMismatch) {
				t.Errorf("error = %v, want ErrMismatch", err)
			}

			if after, _ := os.ReadFile(hostkey.Path(sshDir)); string(after) != string(before) {
				t.Errorf("known_hosts = %q after the logout, want it unchanged: %q", after, before)
			}
		})
	}
}
