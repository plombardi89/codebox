package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/statesync"
)

// fakeSyncer stands in for a data directory's shared state, recording what
// commands ask of it.
type fakeSyncer struct {
	mu    sync.Mutex
	calls []string

	// pullErr is what Pull returns; onPull and onPush, if set, are called
	// by Pull and Push, with how many times each has been called.
	pullErr error
	onPull  func(n int)
	onPush  func(n int)

	opts statesync.Options
}

func (f *fakeSyncer) record(call string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, call)

	n := 0

	for _, c := range f.calls {
		if strings.Fields(c)[0] == strings.Fields(call)[0] {
			n++
		}
	}

	return n
}

func (f *fakeSyncer) Pull(context.Context) error {
	if n := f.record("pull"); f.onPull != nil {
		f.onPull(n)
	}

	return f.pullErr
}

func (f *fakeSyncer) Push(_ context.Context, message string) error {
	if n := f.record("push " + message); f.onPush != nil {
		f.onPush(n)
	}

	return nil
}

func (f *fakeSyncer) Commit(_ context.Context, message string) error {
	f.record("commit " + message)

	return nil
}

func (f *fakeSyncer) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.calls)
}

// shareState makes the test's data directory one whose state is shared,
// through the returned fake.
func shareState(t *testing.T, env *testEnv) *fakeSyncer {
	t.Helper()

	fake := &fakeSyncer{}

	orig := openStateSync
	openStateSync = func(_ context.Context, _ string, opts statesync.Options) (stateSyncer, error) {
		fake.opts = opts

		return fake, nil
	}

	t.Cleanup(func() { openStateSync = orig })

	writeTestFile(t, filepath.Join(env.dataDir, ".codebox-state"), `{"protocol":1,"branch":"main"}`+"\n")

	return fake
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// block blocks mybox, as a conflict does.
func block(t *testing.T, env *testEnv) {
	t.Helper()

	writeTestFile(t, filepath.Join(env.dataDir, ".conflicts", "box-mybox.json"), `{"unit":"box mybox"}`+"\n")
}

// TestSharedState_EveryCommandHasAPolicy: every command says how it syncs,
// and every policy is a command's: one forgotten would be taken to change
// boxes, and refused when the repository cannot be reached.
func TestSharedState_EveryCommandHasAPolicy(t *testing.T) {
	t.Parallel()

	root := newTestRoot(t)
	seen := map[string]bool{}

	var walk func(c *cobra.Command)

	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}

		if c == root {
			return
		}

		path := strings.TrimPrefix(c.CommandPath(), "codebox ")
		seen[path] = true

		if _, ok := syncPolicies[path]; !ok && c.RunE != nil {
			t.Errorf("%q has no sync policy", path)
		}
	}

	walk(root)

	for path := range syncPolicies {
		if !seen[path] {
			t.Errorf("the sync policy of %q is no command's", path)
		}
	}
}

// TestSharedState_SyncsAroundEveryCommand: a command brings the state up to
// date before it runs, and sends what it changed after -- even when it
// fails.
func TestSharedState_SyncsAroundEveryCommand(t *testing.T) {
	env := newTestEnv(t)
	fake := shareState(t, env)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	fake.onPull = func(n int) {
		if n == 1 && env.provider.downCalls != 0 {
			t.Error("the command ran before the state was brought up to date")
		}
	}

	if err := env.run("down", "mybox"); err != nil {
		t.Fatalf("down: %v", err)
	}

	if err := env.run("down", "nosuchbox"); !errors.Is(err, errNoSuchBox) {
		t.Errorf("down nosuchbox = %v, want its own error kept", err)
	}

	want := []string{"pull", "push codebox down mybox", "pull", "push codebox down nosuchbox"}
	if got := fake.Calls(); !slices.Equal(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

// TestSharedState_NotShared: a data directory whose state is not shared runs
// no git: the tests run with no PATH.
func TestSharedState_NotShared(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	if err := env.run("down", "mybox"); err != nil {
		t.Fatalf("down: %v", err)
	}

	if err := env.run("state", "status"); err != nil || !strings.Contains(env.out.String(), "not shared") {
		t.Errorf("state status = %v, %q; want it said the state is not shared", err, env.out)
	}

	if err := env.run("state", "resolve", "mybox", "current"); err == nil {
		t.Error("state resolve of unshared state succeeded")
	}
}

// TestSharedState_WhenTheStateCannotBeBroughtUpToDate: a command that reads
// boxes goes on with this machine's copy; one that changes them refuses,
// unless with --offline, and only if the repository could not be reached or
// a box is busy -- never past state that is not sound. What a command that
// went on changed is committed, not sent.
func TestSharedState_WhenTheStateCannotBeBroughtUpToDate(t *testing.T) {
	unreachable := fmt.Errorf("%w: no route to host", statesync.ErrUnreachable)
	busy := fmt.Errorf("%w: mybox", statesync.ErrBusy)
	unsound := fmt.Errorf("%w: a private key", statesync.ErrIntegrity)

	for name, tt := range map[string]struct {
		pullErr  error
		args     []string
		wantRan  bool
		wantLast string
	}{
		"ls, unreachable":         {unreachable, []string{"ls"}, true, "commit codebox ls"},
		"ls, unsound":             {unsound, []string{"ls"}, true, "commit codebox ls"},
		"down, unreachable":       {unreachable, []string{"down", "mybox"}, false, "pull"},
		"down, busy":              {busy, []string{"down", "mybox"}, false, "pull"},
		"down, unsound":           {unsound, []string{"down", "mybox"}, false, "pull"},
		"down --offline, unsound": {unsound, []string{"down", "mybox", "--offline"}, false, "pull"},
		"down --offline, unreachable": {
			unreachable, []string{"down", "mybox", "--offline"}, true, "commit codebox down mybox",
		},
		"down --offline, busy": {busy, []string{"down", "mybox", "--offline"}, true, "commit codebox down mybox"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			fake := shareState(t, env)
			fake.pullErr = tt.pullErr

			writeExistingBox(t, env, tailnetBox(state.StatusUp))

			err := env.run(tt.args...)

			switch {
			case tt.wantRan && err != nil:
				t.Fatalf("%v: %v", tt.args, err)
			case !tt.wantRan && !errors.Is(err, tt.pullErr):
				t.Fatalf("%v = %v, want it refused, with %v", tt.args, err, tt.pullErr)
			case !tt.wantRan && errors.Is(err, statesync.ErrUnreachable) && !strings.Contains(err.Error(), "--offline"):
				t.Errorf("error %q does not mention --offline", err)
			}

			if ran := env.provider.downCalls > 0 || tt.args[0] == "ls"; ran != tt.wantRan {
				t.Errorf("ran %v, want %v", ran, tt.wantRan)
			}

			if calls := fake.Calls(); calls[len(calls)-1] != tt.wantLast {
				t.Errorf("calls = %q, want the last %q", calls, tt.wantLast)
			}
		})
	}
}

// TestSharedState_ABlockedBox: a box changed differently on two machines is
// changed by no command, listed as blocked, and connected to only with a
// host key pinned; the other boxes are not blocked.
func TestSharedState_ABlockedBox(t *testing.T) {
	env := newTestEnv(t)
	shareState(t, env)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	other := tailnetBox(state.StatusUp)
	other.Name = "other"
	writeExistingBox(t, env, other)

	block(t, env)
	stubTailnet(t, func(context.Context, string) (string, error) { return tailnetName, nil })

	for _, args := range [][]string{
		{"down", "mybox"},
		{"up", "mybox"},
		{"rm", "mybox", "--yes"},
		{"firewall", "allow", "mybox", "203.0.113.7"},
		{"ssh", "mybox", "--manual"},
	} {
		if err := env.run(args...); !errors.Is(err, errBlocked) || !strings.Contains(err.Error(), "state resolve") {
			t.Errorf("%v = %v, want it refused as blocked, with how to resolve it", args, err)
		}
	}

	if env.provider.downCalls+env.provider.upCalls+env.provider.deleteCalls != 0 || len(env.provider.Rules()) != 0 {
		t.Error("the provider was asked to act on a blocked box")
	}

	if err := env.run("down", "other"); err != nil {
		t.Errorf("down other: %v", err)
	}

	if err := env.run("ls", "--refresh"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	if !strings.Contains(env.out.String(), "up (blocked)") || !strings.Contains(env.errOut.String(), "Blocked") {
		t.Errorf("ls printed %q, %q; want mybox marked blocked", env.out, env.errOut)
	}

	for _, req := range env.provider.statusRequests {
		if req.Box.Name == "mybox" {
			t.Error("ls --refresh refreshed a blocked box")
		}
	}

	// With a host key pinned, the box is connected to, as this machine
	// has it.
	pin(t, env, newHostKey(t).PublicKey())

	if err := env.run("ssh", "mybox", "--manual"); err != nil {
		t.Errorf("ssh --manual with a pinned key: %v", err)
	}
}

// TestSharedState_SSHSendsBeforeItExecs: ssh replaces codebox, which sends
// what it changed first -- and connects to nothing another machine changed
// meanwhile, as sending it may have taken in.
func TestSharedState_SSHSendsBeforeItExecs(t *testing.T) {
	for name, rebuilt := range map[string]bool{"unchanged": false, "rebuilt meanwhile": true} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			fake := shareState(t, env)
			writeExistingBox(t, env, tailnetBox(state.StatusUp))
			pin(t, env, newHostKey(t).PublicKey())
			stubTailnet(t, func(context.Context, string) (string, error) { return tailnetName, nil })

			fake.onPush = func(int) {
				if rebuilt {
					box := tailnetBox(state.StatusUp)
					box.VMID = "vm-2"
					env.writeBox(t, box)
				}
			}

			var callsAtExec []string

			stubExecSSH(t, func([]string) { callsAtExec = fake.Calls() })

			err := env.run("ssh", "mybox")

			switch {
			case rebuilt && (err == nil || callsAtExec != nil):
				t.Errorf("ssh = %v, ran: %v; want it refused, ssh not run", err, callsAtExec != nil)
			case !rebuilt && err != nil:
				t.Fatalf("ssh: %v", err)
			case !rebuilt && !slices.Equal(callsAtExec, []string{"pull", "push codebox ssh mybox"}):
				t.Errorf("calls when ssh ran = %q, want the state pulled and pushed", callsAtExec)
			}
		})
	}
}

// TestSharedState_TTLGrant: a --ttl grant is sent as soon as it is made, and
// whether it is still the command's to revoke is decided on the state
// brought up to date: another machine may have taken it over.
func TestSharedState_TTLGrant(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fake := shareState(t, env)

	fake.onPull = func(n int) {
		if n != 2 {
			return
		}

		// Another machine revoked it, and granted it again, permanently.
		st := loadState(t, env, "mybox")
		if len(st.TTLGrants) != 1 {
			t.Errorf("grants = %+v when deciding on the revoke, want the one sent", st.TTLGrants)
		}

		st.TTLGrants = nil
		env.writeBox(t, st)
	}

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "50ms"); err != nil {
		t.Fatalf("allow --ttl: %v", err)
	}

	msg := "push codebox firewall allow mybox 203.0.113.7"
	if got, want := fake.Calls(), []string{"pull", msg, "pull", msg}; !slices.Equal(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}

	if len(fw.Rules()) != 1 || !strings.Contains(env.out.String(), "taken over") {
		t.Errorf("rules %q, output %q; want the grant taken over elsewhere left in place", fw.Rules(), env.out)
	}
}

// TestSharedState_ABoxDeletedElsewhere: a box another machine deleted has
// its entry in codebox's ssh_config removed here too.
func TestSharedState_ABoxDeletedElsewhere(t *testing.T) {
	env := newTestEnv(t)
	fake := shareState(t, env)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	if err := sshconfig.WriteBoxEntry(env.dataDir, "mybox", "", tailnetName, sshconfig.Access{Port: 22}); err != nil {
		t.Fatal(err)
	}

	if err := env.run("ls"); err != nil {
		t.Fatal(err)
	}

	fake.opts.BoxGone(t.Context(), "mybox")

	if data, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); err != nil || strings.Contains(string(data), "mybox") {
		t.Errorf("ssh_config = %q, %v; want mybox's entry removed", data, err)
	}
}

// TestUp_KeepsASharedPublicKey: a box whose private key is on the machine
// that created it keeps its public key, which identifies its resources: it
// is created again with Tailscale SSH, which needs no private key, and not
// otherwise.
func TestUp_KeepsASharedPublicKey(t *testing.T) {
	for name, tailscaleSSH := range map[string]bool{"Tailscale SSH": true, "with its key": false} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			shareState(t, env)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			env.provider.tailscaleSSH = tailscaleSSH

			writeExistingBox(t, env, tailnetBox(state.StatusDeleted))

			sshDir := datadir.SSHDir(env.dataDir, "mybox")
			if err := os.Remove(sshkey.PrivateKeyPath(sshDir)); err != nil {
				t.Fatal(err)
			}

			pub, err := sshkey.ReadPublicKey(sshDir)
			if err != nil {
				t.Fatal(err)
			}

			err = env.run("up", "mybox", "--wait", "0")

			switch {
			case tailscaleSSH && err != nil:
				t.Fatalf("up: %v", err)
			case !tailscaleSSH && (err == nil || !strings.Contains(err.Error(), "machine that created the box")):
				t.Errorf("up = %v, want it refused, saying where the private key is", err)
			}

			if now, err := sshkey.ReadPublicKey(sshDir); err != nil || now != pub {
				t.Errorf("public key = %q, %v; want it kept", now, err)
			}

			if _, err := os.Stat(sshkey.PrivateKeyPath(sshDir)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a private key was made (%v)", err)
			}
		})
	}
}

// TestUp_RefusesABlockedProfile: a profile changed differently on two
// machines is created with by no box.
func TestUp_RefusesABlockedProfile(t *testing.T) {
	env := newTestEnv(t)
	shareState(t, env)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	writeTestFile(t, filepath.Join(env.dataDir, "profiles", "py.yaml"), "packages: [python3]\n")
	writeTestFile(t, filepath.Join(env.dataDir, ".conflicts", "profile-py.json"), "{}\n")

	if err := env.run("up", "newbox", "--profile", "py"); !errors.Is(err, errBlocked) {
		t.Errorf("up = %v, want it refused as blocked", err)
	}

	if env.provider.upCalls != 0 {
		t.Error("the box was created")
	}
}

// TestRmForget_SaysEveryMachineForgets: forgetting a box whose state is
// shared forgets it on every machine, which the prompt says.
func TestRmForget_SaysEveryMachineForgets(t *testing.T) {
	env := newTestEnv(t)
	shareState(t, env)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	if err := env.run("rm", "mybox", "--forget"); err == nil || !strings.Contains(err.Error(), "every machine") {
		t.Errorf("rm --forget = %v, want the prompt to say every machine forgets it", err)
	}
}

// TestLockBoxToChange: a box blocked by the time its lock is had is not
// changed, and its lock is let go.
func TestLockBoxToChange(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	block(t, env)

	log := slog.New(slog.DiscardHandler)

	if _, err := lockBoxToChange(env.dataDir, "mybox", log); !errors.Is(err, errBlocked) {
		t.Errorf("lockBoxToChange = %v, want errBlocked", err)
	}

	release, err := lockBox(env.dataDir, "mybox", log)
	if err != nil {
		t.Fatalf("the lock was kept: %v", err)
	}

	release()
}

// TestCheckProbedVM_PinsNoKeyForABlockedBox: which version of a blocked box
// is right is not known, nor which host key it should present: none is
// pinned for it.
func TestCheckProbedVM_PinsNoKeyForABlockedBox(t *testing.T) {
	env := newTestEnv(t)
	box := tailnetBox(state.StatusUp)
	writeExistingBox(t, env, box)
	block(t, env)

	err := checkProbedVM(t.Context(), env.dataDir, box, newHostKey(t).PublicKey(), slog.New(slog.DiscardHandler))
	if !errors.Is(err, errBlocked) || readKnownHosts(t, env) != "" {
		t.Errorf("checkProbedVM = %v, known_hosts %q; want it refused, nothing pinned", err, readKnownHosts(t, env))
	}
}

// TestSharedState_FileSyncNeedsAPinOnABlockedBox: file sync connects to the
// box, and so is refused for a blocked one with no host key pinned.
func TestSharedState_FileSyncNeedsAPinOnABlockedBox(t *testing.T) {
	env := newTestEnv(t)
	shareState(t, env)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	block(t, env)

	if err := env.run("filesync", "start", "mybox", "/tmp:/home/dev/x"); !errors.Is(err, errBlocked) {
		t.Errorf("filesync start = %v, want it refused as blocked", err)
	}
}

// TestSharedState_AMergeNotFinished: until a merge cut short is finished, no
// command goes on, not even one that reads.
func TestSharedState_AMergeNotFinished(t *testing.T) {
	env := newTestEnv(t)
	fake := shareState(t, env)
	fake.pullErr = fmt.Errorf("%w: %w: mybox", statesync.ErrInterrupted, statesync.ErrBusy)

	for _, args := range [][]string{{"ls"}, {"ls", "--offline"}, {"down", "mybox", "--offline"}} {
		if err := env.run(args...); !errors.Is(err, statesync.ErrInterrupted) {
			t.Errorf("%v = %v, want it refused", args, err)
		}
	}
}

// TestSharedState_TTLGrantOnABoxBlockedMeanwhile: a box blocked while its
// --ttl grant is held may not have the grant on record in the version that
// stays: the grant is revoked all the same, as it was made.
func TestSharedState_TTLGrantOnABoxBlockedMeanwhile(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fake := shareState(t, env)

	fake.onPull = func(n int) {
		if n != 2 {
			return
		}

		st := loadState(t, env, "mybox")
		st.TTLGrants = nil
		env.writeBox(t, st)
		block(t, env)
	}

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "50ms"); err != nil {
		t.Fatalf("allow --ttl: %v", err)
	}

	if len(fw.Rules()) != 0 || !strings.Contains(env.out.String(), "changed differently") {
		t.Errorf("rules %q, output %q; want the grant revoked", fw.Rules(), env.out)
	}
}

// TestUp_RefusesAnotherSpellingOfAProfile: a profile is named one way, so
// that a blocked one cannot be had under another name.
func TestUp_RefusesAnotherSpellingOfAProfile(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeTestFile(t, filepath.Join(env.dataDir, "profiles", "py.yaml"), "packages: [python3]\n")

	if err := env.run("up", "newbox", "--profile", "./py"); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Errorf("up --profile ./py = %v, want the name refused", err)
	}
}
