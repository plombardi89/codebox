package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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

// TestConnectAddress_PinsTheHostKey: 'codebox ssh', the OpenCode tunnel and
// file sync check the key the box presents as 'up' does, and pin it if none
// is -- with --wait or without, before ssh runs, as ssh checks it strictly
// and pins nothing itself.
func TestConnectAddress_PinsTheHostKey(t *testing.T) {
	for _, public := range []bool{false, true} {
		for _, wait := range []time.Duration{0, 5 * time.Second} {
			name := fmt.Sprintf("tailnet, wait %s", wait)
			if public {
				name = fmt.Sprintf("--public, wait %s", wait)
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

				if _, err := connectAddress(cmd, env.dataDir, box, wait, public, true, discardLog()); err != nil {
					t.Fatalf("connectAddress: %v", err)
				}

				if got, want := readKnownHosts(t, env), pinnedLine(hostKey.PublicKey()); got != want {
					t.Errorf("known_hosts = %q, want %q", got, want)
				}

				// Once pinned, another key is refused, on the break-glass
				// path too, with the explanation rather than advice about
				// the network -- when it is probed for, with --wait.
				if wait == 0 {
					return
				}

				box.SSHPort = startSSHServer(t, datadir.SSHDir(env.dataDir, "mybox")).port

				_, err := connectAddress(cmd, env.dataDir, box, wait, public, true, discardLog())
				if !errors.Is(err, hostkey.ErrMismatch) {
					t.Fatalf("connectAddress = %v, want ErrMismatch", err)
				}

				if strings.Contains(err.Error(), "firewall") {
					t.Errorf("error = %q, blames the firewall", err)
				}
			})
		}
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

			host, err := connectAddress(cmd, env.dataDir, box, 5*time.Second, false, true, discardLog())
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

	go func() { done <- checkProbedVM(context.Background(), env.dataDir, box, key, discardLog()) }()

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

// stubExecSSH stands in for running ssh, which 'codebox ssh' replaces itself
// with: an ssh is put on PATH for it to find, and run is called with the
// arguments ssh would be run with.
func stubExecSSH(t *testing.T, run func(args []string)) {
	t.Helper()

	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\nexit 255\n"), 0o700); err != nil {
		t.Fatalf("writing fake ssh: %v", err)
	}

	t.Setenv("PATH", bin)

	orig := execSSH
	execSSH = func(_ string, args, _ []string) error {
		run(args)

		return nil
	}

	t.Cleanup(func() { execSSH = orig })
}

// TestSSH_PinsTheHostKeyBeforeRunningSSH: ssh checks the box's host key
// strictly and pins none itself, so 'codebox ssh' reaches a box that has no
// key pinned and pins the key it presents before running ssh, which then
// connects to that key only.
func TestSSH_PinsTheHostKeyBeforeRunningSSH(t *testing.T) {
	reachAt127(t)

	env := newTestEnv(t)
	hostKey := newHostKey(t)
	newProbeBoxWithHostKey(t, env, hostKey)

	var (
		args         []string
		pinnedAtExec string
		entryAtExec  []byte
	)

	stubExecSSH(t, func(a []string) {
		args, pinnedAtExec = a, readKnownHosts(t, env)
		entryAtExec, _ = os.ReadFile(sshconfig.ConfigPath(env.dataDir))
	})

	if err := env.run("ssh", "mybox"); err != nil {
		t.Fatalf("ssh: %v", err)
	}

	if args == nil {
		t.Fatal("ssh was not run")
	}

	if want := pinnedLine(hostKey.PublicKey()); pinnedAtExec != want {
		t.Errorf("known_hosts when ssh ran = %q, want %q", pinnedAtExec, want)
	}

	if !slices.Equal(args[1:3], []string{"-F", sshconfig.ConfigPath(env.dataDir)}) ||
		!strings.Contains(string(entryAtExec), "StrictHostKeyChecking yes") {
		t.Errorf("ssh arguments %q with ssh_config %q do not check the host key strictly", args, entryAtExec)
	}
}

// TestSSH_ManualPinsTheHostKeyFirst: the command --manual prints checks the
// key strictly, as 'codebox ssh' does, so a box with no key pinned is reached
// and its key pinned first. One that cannot be reached still gets its
// command printed, with a warning that it will not connect until the key is
// pinned.
func TestSSH_ManualPinsTheHostKeyFirst(t *testing.T) {
	t.Run("reachable", func(t *testing.T) {
		reachAt127(t)

		env := newTestEnv(t)
		hostKey := newHostKey(t)
		newProbeBoxWithHostKey(t, env, hostKey)

		if err := env.run("ssh", "mybox", "--manual"); err != nil {
			t.Fatalf("ssh --manual: %v", err)
		}

		if got, want := readKnownHosts(t, env), pinnedLine(hostKey.PublicKey()); got != want {
			t.Errorf("known_hosts = %q, want %q", got, want)
		}

		if !strings.Contains(env.out.String(), "HostName=127.0.0.1") {
			t.Errorf("output = %q, want the ssh command", env.out)
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		reachAt127(t)

		env := newTestEnv(t)
		box := tailnetBox(state.StatusUp)
		box.SSHPort = closedPort(t)
		writeExistingBox(t, env, box)

		if err := env.run("ssh", "mybox", "--manual"); err != nil {
			t.Fatalf("ssh --manual: %v", err)
		}

		if !strings.Contains(env.out.String(), "HostName=127.0.0.1") {
			t.Errorf("output = %q, want the ssh command", env.out)
		}

		for _, want := range []string{"not pinned", "codebox ssh mybox"} {
			if !strings.Contains(env.errOut.String(), want) {
				t.Errorf("stderr = %q, want it to mention %q", env.errOut, want)
			}
		}

		if got := readKnownHosts(t, env); got != "" {
			t.Errorf("known_hosts = %q, want nothing pinned", got)
		}
	})
}

// closedPort returns a loopback port that nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()

	port, err := freeLocalPort(context.Background())
	if err != nil {
		t.Fatalf("freeLocalPort: %v", err)
	}

	return port
}

// TestFileSyncStart_PinsTheHostKeyFirst: mutagen's ssh checks the box's host
// key strictly and pins none itself, so a box with no key pinned is reached,
// and its key pinned, before any session is created.
func TestFileSyncStart_PinsTheHostKeyFirst(t *testing.T) {
	reachAt127(t)

	env := newTestEnv(t)
	hostKey := newHostKey(t)
	newProbeBoxWithHostKey(t, env, hostKey)

	bin := t.TempDir()
	script := "#!/bin/sh\n[ -s '" + knownHostsPath(env) + "' ] || { echo 'no host key pinned' >&2; exit 1; }\n" +
		"echo \"mutagen $*\"\n"

	if err := os.WriteFile(filepath.Join(bin, "mutagen"), []byte(script), 0o700); err != nil {
		t.Fatalf("writing fake mutagen: %v", err)
	}

	fakeSSHTools(t, bin)
	t.Setenv("PATH", bin)

	if err := env.run("filesync", "start", "mybox", t.TempDir()+":/home/dev/project"); err != nil {
		t.Fatalf("filesync start: %v", err)
	}

	if got, want := readKnownHosts(t, env), pinnedLine(hostKey.PublicKey()); got != want {
		t.Errorf("known_hosts = %q, want %q", got, want)
	}
}

// TestHostKeyThatCannotBePinned_FailsTheCommand: a host key that cannot be
// written is not left for a later connection to pin, as ssh pins none and
// connects to no box without one. The command fails, naming the file, and
// ssh is not run.
func TestHostKeyThatCannotBePinned_FailsTheCommand(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write to a read-only directory")
	}

	for name, args := range map[string][]string{
		"up":         {"up", "mybox", "--wait", "5s"},
		"ssh":        {"ssh", "mybox"},
		"ssh --wait": {"ssh", "mybox", "--wait", "5s"},
	} {
		t.Run(name, func(t *testing.T) {
			fastPolling(t)
			reachAt127(t)

			env := newTestEnv(t)
			newProbeBox(t, env)

			ran := false

			stubExecSSH(t, func([]string) { ran = true })

			sshDir := datadir.SSHDir(env.dataDir, "mybox")
			if err := os.Chmod(sshDir, 0o500); err != nil {
				t.Fatalf("chmod: %v", err)
			}

			t.Cleanup(func() { _ = os.Chmod(sshDir, 0o700) })

			err := env.run(args...)
			if err == nil || !strings.Contains(err.Error(), knownHostsPath(env)) {
				t.Fatalf("%v: error = %v, want the failure to pin the key in %s", args, err, knownHostsPath(env))
			}

			if ran {
				t.Error("ssh was run with no host key pinned for the box")
			}
		})
	}
}
