package cli

import (
	"bytes"
	"context"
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
		Name: "mybox", Provider: "hetzner", Status: state.StatusUp,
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

// TestFirewallAllow_TTLRevokesOnCancellation verifies that an interrupted
// time-bounded grant is still revoked. Reusing the cancelled command context
// for the revoke would leave the box exposed.
func TestFirewallAllow_TTLRevokesOnCancellation(t *testing.T) {
	env, fw := newFirewallEnv(t)

	ctx, cancel := context.WithCancel(context.Background())

	env.root.SetArgs([]string{
		"firewall", "allow", "mybox", "203.0.113.7",
		"--ttl", "1h", "--data-dir", env.dataDir,
	})

	done := make(chan error, 1)

	go func() {
		done <- env.root.ExecuteContext(ctx)
	}()

	// Give the command time to install the rule, then interrupt it.
	for range 100 {
		if len(fw.Rules()) > 0 {
			break
		}

		<-time.After(5 * time.Millisecond)
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatalf("allow --ttl after cancellation: %v", err)
	}

	if len(fw.Rules()) != 0 {
		t.Error("the allowance was not revoked after cancellation; the box is still exposed")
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
