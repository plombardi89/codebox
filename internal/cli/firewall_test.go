package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/interrupt"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

// newFirewallEnv builds a root command whose provider supports firewalls,
// with a running tailnet box.
func newFirewallEnv(t *testing.T) (*testEnv, *fakeFirewaller) {
	t.Helper()

	fw := &fakeFirewaller{fakeProvider: &fakeProvider{name: "hetzner"}}

	env := newTestEnvWith(t, fw)
	env.provider = fw.fakeProvider

	env.writeBox(t, &state.Box{
		Name: "mybox", Provider: "hetzner", Status: state.StatusUp, Network: state.NetworkTailscale,
		IP: "192.0.2.1", SSHPort: 2222,
	})

	return env, fw
}

func TestFirewallAllowAndRevoke(t *testing.T) {
	env, fw := newFirewallEnv(t)

	// The default posture is the interesting one: it is said plainly rather
	// than shown as an empty list -- as what codebox allows, which is all it
	// checked, not as a claim about how the box can be reached.
	if err := env.run("firewall", "ls", "mybox"); err != nil {
		t.Fatalf("firewall ls: %v", err)
	}

	if got := env.errOut.String(); !strings.Contains(got, "codebox allows no public SSH to mybox") ||
		strings.Contains(got, "Tailscale only") {
		t.Errorf("stderr = %q, want it to say codebox allows no public SSH, and nothing more", got)
	}

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7"); err != nil {
		t.Fatalf("firewall allow: %v", err)
	}

	// A bare address is stored as a single-host prefix.
	if !slices.Equal(fw.Rules(), []string{"203.0.113.7/32"}) {
		t.Fatalf("rules = %v, want 203.0.113.7/32", fw.Rules())
	}

	if !strings.Contains(env.out.String(), "codebox ssh mybox --public") {
		t.Errorf("output = %q, want it to say how to connect to a tailnet box", env.out)
	}

	if err := env.run("firewall", "ls", "mybox"); err != nil {
		t.Fatalf("firewall ls: %v", err)
	}

	if !strings.Contains(env.out.String(), "203.0.113.7/32") {
		t.Errorf("ls output missing the rule:\n%s", env.out)
	}

	if !strings.Contains(env.errOut.String(), "codebox allows public SSH to mybox from") {
		t.Errorf("stderr = %q, want it to say what codebox allows", env.errOut)
	}

	if err := env.run("firewall", "revoke", "mybox", "203.0.113.7/32"); err != nil {
		t.Fatalf("firewall revoke: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Errorf("got %d rules after revoke, want 0", len(fw.Rules()))
	}
}

// TestFirewallAllow_AnyRequiresConfirmation guards the most dangerous action
// the tool offers, in either address family. With a non-terminal stdin it is
// refused rather than left waiting on a prompt.
func TestFirewallAllow_AnyRequiresConfirmation(t *testing.T) {
	for name, tt := range map[string]struct {
		args []string
		want string
	}{
		"--allow-any":       {args: []string{"--allow-any"}, want: provider.AllowAnyCIDR},
		"::/0":              {args: []string{"::/0"}, want: "::/0"},
		"::ffff:0.0.0.0/96": {args: []string{"::ffff:0.0.0.0/96"}, want: provider.AllowAnyCIDR},
	} {
		t.Run(name, func(t *testing.T) {
			env, fw := newFirewallEnv(t)

			args := append([]string{"firewall", "allow", "mybox"}, tt.args...)

			err := env.run(args...)
			if err == nil || !strings.Contains(err.Error(), "--yes") {
				t.Fatalf("error = %v, want a refusal asking for --yes", err)
			}

			if len(fw.Rules()) != 0 {
				t.Error("a rule was created despite the confirmation being refused")
			}

			if err := env.run(append(args, "--yes")...); err != nil {
				t.Fatalf("with --yes: %v", err)
			}

			if !slices.Equal(fw.Rules(), []string{tt.want}) {
				t.Errorf("rules = %v, want a single %s rule", fw.Rules(), tt.want)
			}
		})
	}
}

func TestFirewallAllow_RejectsAllowAnyWithExplicitCIDR(t *testing.T) {
	env, _ := newFirewallEnv(t)

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--allow-any", "--yes"); err == nil {
		t.Error("allow accepted --allow-any together with an explicit CIDR")
	}
}

// runInBackground starts a command and returns a cancel function and a
// channel delivering its result.
func (e *testEnv) runInBackground(args ...string) (context.CancelFunc, <-chan error) {
	ctx, cancel := context.WithCancel(context.Background())

	e.root.SetArgs(append(args, "--data-dir", e.dataDir))

	done := make(chan error, 1)

	go func() {
		done <- e.root.ExecuteContext(ctx)
	}()

	return cancel, done
}

// interruptedCleanly reports whether err, from a command stopped by Ctrl-C,
// says only that it was interrupted -- which is not shown to the user.
func interruptedCleanly(err error) bool {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(&interrupt.SignalError{Signal: os.Interrupt})

	return err != nil && !interrupt.ShouldReport(ctx, err)
}

// TestFirewallAllow_TTLInterruptExitsAsInterrupted: Ctrl-C during the wait
// revokes the grant and then exits as an interrupted command does, with 130
// and no error printed, so a script can tell it from a grant that ran its
// course.
func TestFirewallAllow_TTLInterruptExitsAsInterrupted(t *testing.T) {
	env, fw := newFirewallEnv(t)

	ctx, cancel := context.WithCancelCause(context.Background())

	env.root.SetArgs([]string{"firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h", "--data-dir", env.dataDir})

	done := make(chan error, 1)

	go func() { done <- env.root.ExecuteContext(ctx) }()

	waitFor(t, "the allowance", func() bool { return len(fw.Rules()) > 0 })
	cancel(&interrupt.SignalError{Signal: os.Interrupt})

	err := <-done

	if code := interrupt.ExitCode(ctx, err); code != 130 {
		t.Errorf("exit code = %d (error %v), want 130", code, err)
	}

	if interrupt.ShouldReport(ctx, err) {
		t.Errorf("error %v would be printed after a clean revoke", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("the allowance was not revoked")
	}
}

// waitFor polls cond until it holds or a second passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	for range 200 {
		if cond() {
			return
		}

		time.Sleep(5 * time.Millisecond)
	}

	t.Fatalf("timed out waiting for %s", what)
}

func TestFirewallAllow_TTLRevokesAtExpiry(t *testing.T) {
	env, fw := newFirewallEnv(t)

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "50ms"); err != nil {
		t.Fatalf("allow --ttl: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("the allowance outlived its --ttl")
	}

	if grants := loadState(t, env, "mybox").TTLGrants; len(grants) != 0 {
		t.Errorf("TTL grants = %+v after the revoke, want the record removed", grants)
	}
}

// otherCommand returns an environment for a second codebox command on the
// same data directory and providers, as from another terminal, so it can run
// while the first one does.
func (e *testEnv) otherCommand(t *testing.T, providers ...provider.Provider) *testEnv {
	t.Helper()

	other := newTestEnvWith(t, providers...)
	other.dataDir = e.dataDir
	other.provider = e.provider

	return other
}

// startTTLGrant starts 'firewall allow --ttl 1h' in the background and waits
// until its grant is open and recorded.
func startTTLGrant(t *testing.T, env *testEnv, fw *fakeFirewaller, cidr string) (context.CancelFunc, <-chan error) {
	t.Helper()

	cancel, done := env.runInBackground("firewall", "allow", "mybox", cidr, "--ttl", "1h")

	waitFor(t, "the grant to be recorded", func() bool {
		st, err := state.Load(state.Path(filepath.Join(env.dataDir, "mybox")))

		return len(fw.Rules()) > 0 && err == nil && len(st.TTLGrants) == 1
	})

	return cancel, done
}

// TestFirewallAllow_TTLLeavesAGrantTakenOver: an operator revokes the range
// during the wait and grants it again, permanently. The timer must leave the
// new grant alone: it revokes only the grant it still holds.
func TestFirewallAllow_TTLLeavesAGrantTakenOver(t *testing.T) {
	env, fw := newFirewallEnv(t)
	cancel, done := startTTLGrant(t, env, fw, "203.0.113.7")

	other := env.otherCommand(t, fw)

	if err := other.run("firewall", "revoke", "mybox", "203.0.113.7"); err != nil {
		t.Fatalf("firewall revoke: %v", err)
	}

	if err := other.run("firewall", "allow", "mybox", "203.0.113.7"); err != nil {
		t.Fatalf("firewall allow: %v", err)
	}

	cancel()

	if err := <-done; !interruptedCleanly(err) {
		t.Fatalf("allow --ttl: %v", err)
	}

	if !slices.Equal(fw.Rules(), []string{"203.0.113.7/32"}) {
		t.Errorf("rules = %v, want the permanent grant left in place", fw.Rules())
	}

	if !strings.Contains(env.out.String(), "left as it is") {
		t.Errorf("output = %q, want it to say the allowance was left alone", env.out)
	}
}

// TestFirewallAllow_PermanentAllowTakesOverATTLGrant: allowing a range that a
// --ttl command is holding, without --ttl, makes it permanent, says so, and
// the timer then leaves it in place.
func TestFirewallAllow_PermanentAllowTakesOverATTLGrant(t *testing.T) {
	env, fw := newFirewallEnv(t)
	cancel, done := startTTLGrant(t, env, fw, "203.0.113.7")

	other := env.otherCommand(t, fw)

	if err := other.run("firewall", "allow", "mybox", "203.0.113.7"); err != nil {
		t.Fatalf("firewall allow: %v", err)
	}

	if !strings.Contains(other.out.String(), "now permanent") {
		t.Errorf("output = %q, want it to say the grant is now permanent", other.out)
	}

	if grants := loadState(t, env, "mybox").TTLGrants; len(grants) != 0 {
		t.Errorf("TTL grants = %+v, want the taken-over grant's record removed", grants)
	}

	cancel()

	if err := <-done; !interruptedCleanly(err) {
		t.Fatalf("allow --ttl: %v", err)
	}

	if len(fw.Rules()) != 1 {
		t.Error("the timer revoked a grant made permanent")
	}
}

// TestFirewallAllow_WhenTheGrantCannotBeRecorded covers a state file that
// cannot be written. A --ttl grant that is not on record would not be its
// command's to revoke, and would stay open, so it is rolled back at once. A
// permanent grant that cannot take over a --ttl one says the timer may still
// revoke it.
func TestFirewallAllow_WhenTheGrantCannotBeRecorded(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write to a read-only directory")
	}

	for name, tt := range map[string]struct {
		args      []string
		pending   bool
		wantRules int
		want      string
	}{
		"--ttl":                  {args: []string{"--ttl", "1h"}, want: "recording the --ttl grant"},
		"permanent, taking over": {pending: true, wantRules: 1, want: "may still revoke it"},
	} {
		t.Run(name, func(t *testing.T) {
			env, fw := newFirewallEnv(t)

			if tt.pending {
				box := loadState(t, env, "mybox")
				box.AddTTLGrant("203.0.113.7/32", time.Now().Add(time.Hour))
				env.writeBox(t, box)
			}

			boxDir := filepath.Join(env.dataDir, "mybox")
			if err := os.Chmod(boxDir, 0o500); err != nil {
				t.Fatalf("chmod: %v", err)
			}

			t.Cleanup(func() { _ = os.Chmod(boxDir, 0o700) })

			err := env.run(append([]string{"firewall", "allow", "mybox", "203.0.113.7"}, tt.args...)...)
			if err == nil {
				t.Fatal("allow succeeded although the box's state could not be saved")
			}

			if !strings.Contains(err.Error()+env.out.String(), tt.want) {
				t.Errorf("error = %v, output = %q; want %q", err, env.out, tt.want)
			}

			if len(fw.Rules()) != tt.wantRules {
				t.Errorf("rules = %v, want %d", fw.Rules(), tt.wantRules)
			}
		})
	}
}

// TestFirewallRevoke_RemovesTTLGrantRecords: a range revoked by hand is no
// longer a --ttl command's to revoke.
func TestFirewallRevoke_RemovesTTLGrantRecords(t *testing.T) {
	env, fw := newFirewallEnv(t)

	box := loadState(t, env, "mybox")
	box.AddTTLGrant("203.0.113.7/32", time.Now().Add(time.Hour))
	box.AddTTLGrant("198.51.100.0/24", time.Now().Add(time.Hour))
	env.writeBox(t, box)
	fw.SetRules("203.0.113.7/32", "198.51.100.0/24")

	if err := env.run("firewall", "revoke", "mybox", "203.0.113.7"); err != nil {
		t.Fatalf("firewall revoke: %v", err)
	}

	if grants := loadState(t, env, "mybox").TTLGrants; len(grants) != 1 || grants[0].CIDR != "198.51.100.0/24" {
		t.Errorf("TTL grants = %+v, want only the other range's", grants)
	}

	if err := env.run("firewall", "revoke", "mybox", "--all"); err != nil {
		t.Fatalf("firewall revoke --all: %v", err)
	}

	if grants := loadState(t, env, "mybox").TTLGrants; len(grants) != 0 {
		t.Errorf("TTL grants = %+v after revoke --all, want none", grants)
	}
}

// TestFirewallLs_ShowsTTLGrants: a range a --ttl command holds is shown with
// its expiry, and one past its expiry -- the command holding it stopped
// without revoking it -- is flagged with what to do.
func TestFirewallLs_ShowsTTLGrants(t *testing.T) {
	env, fw := newFirewallEnv(t)

	box := loadState(t, env, "mybox")
	box.AddTTLGrant("203.0.113.7/32", time.Now().Add(time.Hour))
	box.AddTTLGrant("198.51.100.0/24", time.Now().Add(-time.Hour))
	env.writeBox(t, box)
	fw.SetRules("203.0.113.7/32", "198.51.100.0/24", "192.0.2.0/24")

	if err := env.run("firewall", "ls", "mybox"); err != nil {
		t.Fatalf("firewall ls: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(env.out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("output = %q, want a line per range", env.out)
	}

	for i, want := range []string{"until", "codebox firewall revoke mybox 198.51.100.0/24", ""} {
		if want == "" {
			if lines[i] != "192.0.2.0/24" {
				t.Errorf("line %q, want the range alone", lines[i])
			}

			continue
		}

		if !strings.Contains(lines[i], want) {
			t.Errorf("line %q, want it to mention %q", lines[i], want)
		}
	}
}

// brokenPipe is an output stream whose reader has gone away.
type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) { return 0, syscall.EPIPE }

// TestFirewallAllow_TTLRevokesWhenOutputFails covers 'firewall allow --ttl'
// piped into a reader that exits: the grant was added, and the write that
// fails next must not end the command without revoking it.
func TestFirewallAllow_TTLRevokesWhenOutputFails(t *testing.T) {
	env, fw := newFirewallEnv(t)
	env.root.SetOut(brokenPipe{})

	err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")
	if !errors.Is(err, syscall.EPIPE) {
		t.Errorf("error = %v, want the failed write", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("the allowance was left open when writing to stdout failed")
	}
}

// TestFirewallAllow_TTLRequestsCarryThePublicKey covers the revoke at the end
// of a --ttl wait, made from state reloaded then: a provider refuses to
// change a box's firewall without the box's key, which would leave the grant
// open.
func TestFirewallAllow_TTLRequestsCarryThePublicKey(t *testing.T) {
	env, fw := newFirewallEnv(t)

	sshDir := datadir.SSHDir(env.dataDir, "mybox")
	if err := sshkey.Generate(sshDir, discardLog()); err != nil {
		t.Fatalf("generating keys: %v", err)
	}

	pub, err := sshkey.ReadPublicKey(sshDir)
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	cancel, done := env.runInBackground("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")

	waitFor(t, "the allowance", func() bool { return len(fw.Rules()) > 0 })

	// The revoke finds nothing, so the rules are listed as well.
	fw.SetRules()
	cancel()

	if err := <-done; !interruptedCleanly(err) {
		t.Fatalf("allow --ttl: %v", err)
	}

	// The list and allow before the wait, then the revoke and list after.
	reqs := fw.Requests()
	if len(reqs) != 4 {
		t.Fatalf("got %d firewall requests, want 4", len(reqs))
	}

	keyID, err := provider.KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	for i, req := range reqs {
		if req.SSHPublicKey != pub || req.KeyID != keyID {
			t.Errorf("request %d carries public key %q, key ID %q, want the box's", i, req.SSHPublicKey, req.KeyID)
		}
	}
}

// TestFirewallAllow_RejectsANegativeTTL: a negative --ttl would otherwise be
// treated like no TTL at all, and the grant would be permanent.
func TestFirewallAllow_RejectsANegativeTTL(t *testing.T) {
	env, fw := newFirewallEnv(t)

	err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl=-1h")
	if err == nil || !strings.Contains(err.Error(), "--ttl") {
		t.Errorf("error = %v, want the negative --ttl refused", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("a rule was added for a negative --ttl")
	}
}

// TestFirewallAllow_TTLLeavesAnExistingAllowance covers the rule a
// --no-tailscale box is created with: a --ttl grant from the same address
// must not revoke it at expiry, cutting off the only way into the box.
func TestFirewallAllow_TTLLeavesAnExistingAllowance(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fw.SetRules("203.0.113.7/32")

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "50ms"); err != nil {
		t.Fatalf("allow --ttl: %v", err)
	}

	if len(fw.Rules()) != 1 {
		t.Error("--ttl revoked an allowance it did not create")
	}

	if !strings.Contains(env.out.String(), "will not revoke it") {
		t.Errorf("output = %q, want it to explain the allowance is left in place", env.out)
	}
}

// TestFirewallAllow_TTLRevokesAFailedAllow covers a provider that applied the
// rule and then failed: the grant is not left open just because the allow
// reported an error.
func TestFirewallAllow_TTLRevokesAFailedAllow(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fw.allowFailsAfterApplying = errors.New("timed out waiting for the action")

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h"); err == nil {
		t.Fatal("allow --ttl reported success although the allow failed")
	}

	if len(fw.Rules()) != 0 {
		t.Error("a rule applied by a failed allow was left in place")
	}
}

// TestFirewallAllow_TTLReleasesTheLock guards against a grant locking the
// user out of every other command on the box -- including the 'firewall
// revoke' this command suggests -- for the whole TTL. An interrupt revokes
// the grant once the lock is free.
func TestFirewallAllow_TTLReleasesTheLock(t *testing.T) {
	env, fw := newFirewallEnv(t)

	cancel, done := env.runInBackground("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")

	waitFor(t, "the allowance", func() bool { return len(fw.Rules()) > 0 })

	var unlock state.Unlock

	waitFor(t, "the box lock to be released", func() bool {
		u, err := state.LockBox(env.dataDir, "mybox")
		if err != nil {
			return false
		}

		unlock = u

		return true
	})

	// While another command holds the lock, the revoke waits for it.
	cancel()

	time.Sleep(100 * time.Millisecond)

	if len(fw.Rules()) == 0 {
		t.Error("the revoke ran while another command held the box lock")
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	if err := <-done; !interruptedCleanly(err) {
		t.Fatalf("allow --ttl: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("the allowance was not revoked once the lock was free")
	}
}

// TestFirewallRevoke_ReportsAnAbsentRange guards against a typo looking like
// success while the intended range stays open.
func TestFirewallRevoke_ReportsAnAbsentRange(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fw.SetRules("203.0.113.7/32")

	if err := env.run("firewall", "revoke", "mybox", "203.0.113.8"); err != nil {
		t.Fatalf("firewall revoke: %v", err)
	}

	if strings.Contains(env.out.String(), "Revoked") {
		t.Errorf("output = %q, claims a revoke that did not happen", env.out)
	}

	if !strings.Contains(env.errOut.String(), "nothing to revoke") {
		t.Errorf("stderr = %q, want it to say nothing was revoked", env.errOut)
	}

	if len(fw.Rules()) != 1 {
		t.Error("the existing allowance was removed")
	}
}

func TestFirewallLs_ReportsAMissingFirewall(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fw.listErr = provider.ErrNoFirewall

	if err := env.run("firewall", "ls", "mybox"); err != nil {
		t.Fatalf("firewall ls: %v", err)
	}

	if !strings.Contains(env.errOut.String(), "every port on its public address is reachable") {
		t.Errorf("stderr = %q, want a warning that the box is unprotected", env.errOut)
	}

	if strings.Contains(env.errOut.String(), "allows no public SSH") {
		t.Error("an unprotected box was described as closed to public SSH")
	}
}

// TestFirewallRevoke_ConfirmsForAPublicBox covers the lockout: a box created
// without Tailscale has no way in but its public allowances.
func TestFirewallRevoke_ConfirmsForAPublicBox(t *testing.T) {
	env, fw := newFirewallEnv(t)
	env.writeBox(t, &state.Box{
		Name: "mybox", Provider: "hetzner", Status: state.StatusUp, Network: state.NetworkPublic,
		IP: "192.0.2.1", SSHPort: 2222,
	})
	fw.SetRules("203.0.113.7/32")

	if err := env.run("firewall", "revoke", "mybox", "--all"); err == nil {
		t.Fatal("revoke --all on a public box proceeded without confirmation")
	}

	if len(fw.Rules()) != 1 {
		t.Error("the only way into the box was revoked without confirmation")
	}

	if err := env.run("firewall", "revoke", "mybox", "--all", "--yes"); err != nil {
		t.Fatalf("revoke --all --yes: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("revoke --all --yes did not revoke")
	}
}

// TestFirewallAllow_SavesWhatTheProviderRecorded covers a firewall the
// provider had to create: its ID is saved, so later commands can see it and
// revoke a --ttl grant on it.
func TestFirewallAllow_SavesWhatTheProviderRecorded(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fw.recordOnAllow = map[string]string{"firewall_id": "99"}

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7"); err != nil {
		t.Fatalf("firewall allow: %v", err)
	}

	if got := loadState(t, env, "mybox").ProviderData["firewall_id"]; got != "99" {
		t.Errorf("firewall_id on disk = %q, want the one the provider recorded", got)
	}
}

// TestFirewallAllow_TTLReportsAVanishedAllowance ensures a --ttl revoke that
// finds nothing to remove, on a firewall it cannot then read, is reported:
// the grant may still be open on a firewall codebox is not looking at.
func TestFirewallAllow_TTLReportsAVanishedAllowance(t *testing.T) {
	env, fw := newFirewallEnv(t)

	cancel, done := env.runInBackground("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")

	waitFor(t, "the allowance", func() bool { return len(fw.Rules()) > 0 })
	fw.SetRules()
	fw.SetListErr(fmt.Errorf("firewall 42: %w", provider.ErrNoFirewall))
	cancel()

	err := <-done
	if err == nil || !strings.Contains(err.Error(), "was not found when revoking it") {
		t.Errorf("error = %v, want the missing allowance reported", err)
	}
}

// TestFirewallAllow_TTLKeepsAnExistingRuleWhenAllowFails covers a failed
// allow from an address that was already allowed -- the bootstrap rule of a
// --no-tailscale box: revoking it "just in case" would remove the only way in.
func TestFirewallAllow_TTLKeepsAnExistingRuleWhenAllowFails(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fw.SetRules("203.0.113.7/32")
	fw.allowErr = errors.New("transient API error")

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h"); err == nil {
		t.Fatal("allow --ttl succeeded although the allow failed")
	}

	if len(fw.Rules()) != 1 {
		t.Error("a rule that existed before the failed allow was revoked")
	}
}

// TestFirewallAllow_TTLLeavesAnUnverifiableRule covers a failed allow when
// the rules could not be listed beforehand: whether the range was already
// allowed is unknown, so it is left alone and the user told to check. That
// is said even after Ctrl-C, when an error made only of cancellations is not
// shown.
func TestFirewallAllow_TTLLeavesAnUnverifiableRule(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fw.listErr = errors.New("listing failed")
	fw.allowOutcomeUnknown = context.Canceled

	interrupted, cancel := context.WithCancelCause(context.Background())
	cancel(&interrupt.SignalError{Signal: os.Interrupt})

	err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")
	if err == nil || !strings.Contains(err.Error(), "codebox firewall ls mybox") {
		t.Errorf("error = %v, want it to say to check the rules", err)
	}

	if !interrupt.ShouldReport(interrupted, err) {
		t.Errorf("error %v would not be shown after Ctrl-C", err)
	}

	if len(fw.Rules()) != 1 {
		t.Error("a rule of unknown origin was revoked")
	}
}

// TestFirewallAllow_TTLRollbackOfAFailedAllow decides, for an allow that
// failed, whether --ttl revokes the range: only if the provider says it wrote
// the rule, or if that is unknown but the range was positively absent before.
// A range already in a firewall that had come detached from the box -- which
// lists as no firewall at all -- belongs to whoever put it there, and a
// failure to re-attach the firewall must not take it away.
func TestFirewallAllow_TTLRollbackOfAFailedAllow(t *testing.T) {
	detached := fmt.Errorf("firewall 42 is not attached to the server: %w", provider.ErrNoFirewall)
	attachFailed := errors.New("attaching the firewall failed")

	for name, tt := range map[string]struct {
		before          []string
		listErr         error
		appliedFailure  error
		unknownFailure  error
		wantRules       []string
		wantCheckAdvice bool
	}{
		"range already in a detached firewall": {
			before: []string{"203.0.113.7/32"}, listErr: detached, appliedFailure: attachFailed,
			wantRules: []string{"203.0.113.7/32"}, wantCheckAdvice: true,
		},
		"rule written to a detached firewall": {
			listErr: detached, appliedFailure: attachFailed,
		},
		"rule written although the rules could not be listed": {
			listErr: errors.New("listing failed"), appliedFailure: attachFailed,
		},
		"unknown outcome, range absent before": {
			unknownFailure: errors.New("request timed out"),
		},
		"unknown outcome on a detached firewall": {
			listErr: detached, unknownFailure: errors.New("request timed out"),
			wantRules: []string{"203.0.113.7/32"}, wantCheckAdvice: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			env, fw := newFirewallEnv(t)
			fw.SetRules(tt.before...)
			fw.listErr = tt.listErr
			fw.allowFailsAfterApplying = tt.appliedFailure
			fw.allowOutcomeUnknown = tt.unknownFailure

			err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")
			if err == nil {
				t.Fatal("allow --ttl succeeded although the allow failed")
			}

			if !slices.Equal(fw.Rules(), tt.wantRules) {
				t.Errorf("rules = %v, want %v", fw.Rules(), tt.wantRules)
			}

			if advised := strings.Contains(err.Error(), "codebox firewall ls mybox"); advised != tt.wantCheckAdvice {
				t.Errorf("error = %v; advice to check the rules = %v, want %v", err, advised, tt.wantCheckAdvice)
			}
		})
	}
}

// TestFirewall_RefusesADeletedBox covers a box deleted with 'rm --keep-local':
// an allow would create a firewall with nothing to attach it to.
func TestFirewall_RefusesADeletedBox(t *testing.T) {
	env, fw := newFirewallEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDeleted})

	err := env.run("firewall", "allow", "mybox", "203.0.113.7")
	if err == nil || !strings.Contains(err.Error(), "no cloud resources") {
		t.Errorf("error = %v, want the deleted box refused", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("a rule was added for a box with no cloud resources")
	}
}

func TestFirewallRevoke_ChecksArgumentsBeforeAsking(t *testing.T) {
	env, _ := newFirewallEnv(t)
	env.writeBox(t, &state.Box{
		Name: "mybox", Provider: "hetzner", Status: state.StatusUp, Network: state.NetworkPublic, IP: "192.0.2.1",
	})

	err := env.run("firewall", "revoke", "mybox")
	if err == nil || !strings.Contains(err.Error(), "specify a CIDR") {
		t.Errorf("error = %v, want the missing argument reported before any prompt", err)
	}
}

// TestFirewallAllow_TTLAcceptsAnAllowanceAlreadyRevoked covers a grant closed
// by someone else during the wait -- 'firewall revoke', which the command
// itself suggests, or a --recreate that reset the rules. That is not an error.
func TestFirewallAllow_TTLAcceptsAnAllowanceAlreadyRevoked(t *testing.T) {
	env, fw := newFirewallEnv(t)

	cancel, done := env.runInBackground("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")

	waitFor(t, "the allowance", func() bool { return len(fw.Rules()) > 0 })

	// What a 'firewall revoke' from another terminal leaves behind.
	fw.SetRules()
	cancel()

	if err := <-done; !interruptedCleanly(err) {
		t.Errorf("allow --ttl error = %v, want the grant reported as already closed", err)
	}
}

// TestFirewallAllow_TTLAfterTheStateWasRemoved covers the box's local state
// disappearing during the wait. 'rm --forget' leaves the cloud resources --
// and the grant -- in place, so the grant is revoked with the record the
// command started with. A full 'rm' deleted the firewall too, and the revoke
// finds nothing; that is not an error.
func TestFirewallAllow_TTLAfterTheStateWasRemoved(t *testing.T) {
	for name, tt := range map[string]struct {
		cloudDeleted bool
		revokeErr    error
		want         string
	}{
		"rm --forget":                  {want: "Revoked public SSH from 203.0.113.7/32"},
		"rm":                           {cloudDeleted: true, want: "nothing was left to revoke"},
		"rm --forget, revoke fails":    {revokeErr: errFakeProvider, want: "provider's console"},
		"rm, firewall reported absent": {cloudDeleted: true, revokeErr: provider.ErrNothingFound, want: "nothing was left"},
	} {
		t.Run(name, func(t *testing.T) {
			env, fw := newFirewallEnv(t)

			cancel, done := env.runInBackground("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")

			waitFor(t, "the allowance", func() bool { return len(fw.Rules()) > 0 })

			if err := os.RemoveAll(filepath.Join(env.dataDir, "mybox")); err != nil {
				t.Fatalf("removing the box's state: %v", err)
			}

			if tt.cloudDeleted {
				fw.SetRules()
			}

			// Ordered before the command reads it by the cancellation.
			env.provider.err = tt.revokeErr

			cancel()

			err := <-done

			if tt.revokeErr != nil && !errors.Is(tt.revokeErr, provider.ErrNothingFound) {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Errorf("error = %v, want it to mention %q", err, tt.want)
				}

				return
			}

			if !interruptedCleanly(err) {
				t.Errorf("allow --ttl: %v", err)
			}

			if !strings.Contains(env.out.String(), tt.want) {
				t.Errorf("output = %q, want %q", env.out, tt.want)
			}

			if len(fw.Rules()) != 0 {
				t.Error("the allowance was left open")
			}
		})
	}
}

// TestFirewallAllow_TTLAfterTheBoxWasDeleted covers 'rm --keep-local' during
// the wait: the firewall is gone, and with it the grant.
func TestFirewallAllow_TTLAfterTheBoxWasDeleted(t *testing.T) {
	env, fw := newFirewallEnv(t)

	cancel, done := env.runInBackground("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")

	waitFor(t, "the allowance", func() bool { return len(fw.Rules()) > 0 })

	// 'rm --keep-local' deletes the firewall, and the grant with it.
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDeleted})
	fw.SetRules()
	fw.SetListErr(provider.ErrNoFirewall)
	cancel()

	if err := <-done; !interruptedCleanly(err) {
		t.Errorf("allow --ttl error = %v, want nothing to revoke for a deleted box", err)
	}
}
