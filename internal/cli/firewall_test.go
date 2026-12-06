package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// newFirewallEnv builds a root command whose provider supports firewalls.
func newFirewallEnv(t *testing.T) (*testEnv, *fakeFirewaller) {
	t.Helper()

	t.Setenv("PATH", "")

	dataDir := t.TempDir()
	fw := &fakeFirewaller{fakeProvider: &fakeProvider{name: "hetzner"}}

	reg := provider.NewRegistry()
	reg.MustRegister(fw)

	root := NewRootCommand(reg, slog.New(slog.DiscardHandler), new(slog.LevelVar))

	env := &testEnv{
		dataDir:  dataDir,
		root:     root,
		out:      &bytes.Buffer{},
		errOut:   &bytes.Buffer{},
		provider: fw.fakeProvider,
	}

	root.SetOut(env.out)
	root.SetErr(env.errOut)
	root.SetIn(strings.NewReader(""))

	env.writeBox(t, &state.Box{
		Name: "mybox", Provider: "hetzner", Status: state.StatusUp, Network: state.NetworkTailscale,
		IP: "192.0.2.1", SSHPort: 2222,
	})

	return env, fw
}

func TestFirewallLs_ReportsNoPublicAccess(t *testing.T) {
	env, _ := newFirewallEnv(t)

	if err := env.run("firewall", "ls", "mybox"); err != nil {
		t.Fatalf("firewall ls: %v", err)
	}

	// The default posture is the interesting one: say so plainly rather than
	// printing an empty table.
	if !strings.Contains(env.errOut.String(), "Tailscale") {
		t.Errorf("stderr = %q, want it to explain the box is tailnet-only", env.errOut)
	}
}

func TestFirewallAllowAndRevoke(t *testing.T) {
	env, fw := newFirewallEnv(t)

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7"); err != nil {
		t.Fatalf("firewall allow: %v", err)
	}

	if len(fw.Rules()) != 1 {
		t.Fatalf("got %d rules, want 1", len(fw.Rules()))
	}

	// A bare address must be stored as a single-host prefix.
	if fw.Rules()[0] != "203.0.113.7/32" {
		t.Errorf("CIDR = %q, want 203.0.113.7/32", fw.Rules()[0])
	}

	if err := env.run("firewall", "ls", "mybox"); err != nil {
		t.Fatalf("firewall ls: %v", err)
	}

	if !strings.Contains(env.out.String(), "203.0.113.7/32") {
		t.Errorf("ls output missing the rule:\n%s", env.out)
	}

	if err := env.run("firewall", "revoke", "mybox", "203.0.113.7/32"); err != nil {
		t.Fatalf("firewall revoke: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Errorf("got %d rules after revoke, want 0", len(fw.Rules()))
	}
}

func TestFirewallRevokeAll(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fw.SetRules("203.0.113.0/24", "198.51.100.0/24")

	if err := env.run("firewall", "revoke", "mybox", "--all"); err != nil {
		t.Fatalf("firewall revoke --all: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Errorf("got %d rules after revoke --all, want 0", len(fw.Rules()))
	}
}

// TestFirewallAllowAny_RequiresConfirmation guards the most dangerous action
// the tool offers. With a non-terminal stdin it must refuse rather than block.
func TestFirewallAllowAny_RequiresConfirmation(t *testing.T) {
	env, fw := newFirewallEnv(t)

	err := env.run("firewall", "allow", "mybox", "--allow-any")
	if err == nil {
		t.Fatal("allow --allow-any proceeded without confirmation")
	}

	if !strings.Contains(err.Error(), "--yes") {
		t.Errorf("error = %q, want it to mention --yes", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("a rule was created despite the confirmation being refused")
	}
}

func TestFirewallAllowAny_ProceedsWithYes(t *testing.T) {
	env, fw := newFirewallEnv(t)

	if err := env.run("firewall", "allow", "mybox", "--allow-any", "--yes"); err != nil {
		t.Fatalf("allow --allow-any --yes: %v", err)
	}

	if len(fw.Rules()) != 1 || fw.Rules()[0] != provider.AllowAnyCIDR {
		t.Errorf("rules = %+v, want a single %s rule", fw.Rules(), provider.AllowAnyCIDR)
	}
}

// TestFirewallAllow_RejectsAmbiguousCIDR covers the strictness change: a
// prefix with host bits set is ambiguous between one address and 256.
func TestFirewallAllow_RejectsAmbiguousCIDR(t *testing.T) {
	env, fw := newFirewallEnv(t)

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7/24"); err == nil {
		t.Fatal("allow accepted a prefix with host bits set")
	}

	if len(fw.Rules()) != 0 {
		t.Error("a rule was created from an ambiguous CIDR")
	}
}

func TestFirewallAllow_RejectsAllowAnyWithExplicitCIDR(t *testing.T) {
	env, _ := newFirewallEnv(t)

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--allow-any", "--yes"); err == nil {
		t.Error("allow accepted --allow-any together with an explicit CIDR")
	}
}

func TestFirewall_UnsupportedProvider(t *testing.T) {
	t.Setenv("PATH", "")

	dataDir := t.TempDir()

	// A provider with no Firewaller implementation.
	reg := provider.NewRegistry()
	reg.MustRegister(&fakeProvider{name: "hetzner"})

	root := NewRootCommand(reg, slog.New(slog.DiscardHandler), new(slog.LevelVar))
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)

	env := &testEnv{dataDir: dataDir, root: root, out: &bytes.Buffer{}, errOut: &bytes.Buffer{}}
	root.SetOut(env.out)
	root.SetErr(env.errOut)

	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp})

	err := env.run("firewall", "ls", "mybox")
	if err == nil {
		t.Fatal("firewall ls on a provider without firewall support returned nil")
	}

	if !strings.Contains(err.Error(), "does not support firewall") {
		t.Errorf("error = %q, want it to say the provider lacks firewall support", err)
	}
}

func TestFirewall_MissingBox(t *testing.T) {
	env, _ := newFirewallEnv(t)

	err := env.run("firewall", "ls", "nosuchbox")
	if err == nil {
		t.Fatal("firewall ls on a missing box returned nil")
	}

	if !strings.Contains(err.Error(), "no such codebox") {
		t.Errorf("error = %q, want an actionable missing-box message", err)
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

// TestFirewallAllow_TTLRevokesOnCancellation verifies that an interrupted
// time-bounded grant is still revoked. Reusing the cancelled command context
// for the revoke would leave the box exposed.
func TestFirewallAllow_TTLRevokesOnCancellation(t *testing.T) {
	env, fw := newFirewallEnv(t)

	cancel, done := env.runInBackground("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h")

	waitFor(t, "the allowance", func() bool { return len(fw.Rules()) > 0 })
	cancel()

	if err := <-done; err != nil {
		t.Fatalf("allow --ttl after cancellation: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("the allowance was not revoked after cancellation; the box is still exposed")
	}
}

func TestFirewallAllow_TTLRevokesAtExpiry(t *testing.T) {
	env, fw := newFirewallEnv(t)

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7", "--ttl", "50ms"); err != nil {
		t.Fatalf("allow --ttl: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("the allowance outlived its --ttl")
	}
}

// TestFirewallAllow_TTLLeavesAnExistingAllowance covers the rule a
// --no-tailscale box is created with: a --ttl grant from the same address
// used to revoke it at expiry, cutting off the only way into the box.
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
// rule and then failed: the grant must not be left open just because the
// allow reported an error.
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
// user out of the box: while the lock was held for the whole TTL, every
// other command failed -- including the 'firewall revoke' this command
// suggests.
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

	if err := <-done; err != nil {
		t.Fatalf("allow --ttl: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("the allowance was not revoked once the lock was free")
	}
}

func TestWaitUntil(t *testing.T) {
	past := time.Now().Round(0).Add(-time.Second)

	if !waitUntil(context.Background(), past, time.Millisecond) {
		t.Error("waitUntil reported cancellation for a deadline already passed")
	}

	soon := time.Now().Round(0).Add(20 * time.Millisecond)

	if !waitUntil(context.Background(), soon, time.Millisecond) {
		t.Error("waitUntil did not report the deadline")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if waitUntil(ctx, time.Now().Round(0).Add(time.Hour), time.Millisecond) {
		t.Error("waitUntil reported the deadline although the context was cancelled")
	}
}

func TestFirewallAllow_ReportsAnExistingAllowance(t *testing.T) {
	env, fw := newFirewallEnv(t)
	fw.SetRules("203.0.113.7/32")

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7"); err != nil {
		t.Fatalf("firewall allow: %v", err)
	}

	if !strings.Contains(env.out.String(), "was already allowed") {
		t.Errorf("output = %q, want it to say the range was already allowed", env.out)
	}
}

// TestFirewallRevoke_ReportsAnAbsentRange guards against a typo looking like
// success: "Revoked" was printed for a range that was never allowed, while
// the intended range stayed open.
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

// TestFirewallAllow_IPv6AnyRequiresConfirmation closes the gap where only the
// literal 0.0.0.0/0 was confirmed, so ::/0 opened a box to all of IPv6
// without a prompt.
func TestFirewallAllow_IPv6AnyRequiresConfirmation(t *testing.T) {
	env, fw := newFirewallEnv(t)

	if err := env.run("firewall", "allow", "mybox", "::/0"); err == nil {
		t.Fatal("allow ::/0 proceeded without confirmation")
	}

	if len(fw.Rules()) != 0 {
		t.Error("a rule was created despite the confirmation being refused")
	}

	if err := env.run("firewall", "allow", "mybox", "::/0", "--yes"); err != nil {
		t.Fatalf("allow ::/0 --yes: %v", err)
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

	if strings.Contains(env.errOut.String(), "Tailscale only") {
		t.Error("an unprotected box was described as tailnet-only")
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
