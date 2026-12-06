package hetzner

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
)

func TestFirewaller_ReportsWhatChanged(t *testing.T) {
	t.Parallel()

	p, _ := newTestProvider(t)
	req := createRequest(t, "mybox")
	ctx := context.Background()

	if err := p.Up(ctx, req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	added, err := p.AllowSSH(ctx, req, "203.0.113.7")
	if err != nil || !added {
		t.Fatalf("first AllowSSH = (%v, %v), want added", added, err)
	}

	added, err = p.AllowSSH(ctx, req, "203.0.113.7/32")
	if err != nil || added {
		t.Errorf("repeated AllowSSH = (%v, %v), want not added: the range was already allowed", added, err)
	}

	removed, err := p.RevokeSSH(ctx, req, "198.51.100.1")
	if err != nil || removed {
		t.Errorf("RevokeSSH of an absent range = (%v, %v), want not removed", removed, err)
	}

	removed, err = p.RevokeSSH(ctx, req, "203.0.113.7")
	if err != nil || !removed {
		t.Errorf("RevokeSSH = (%v, %v), want removed", removed, err)
	}
}

func TestRevokeAllSSH(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	ctx := context.Background()

	if err := p.Up(ctx, req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	for _, cidr := range []string{"203.0.113.0/24", "198.51.100.7/32"} {
		if _, err := p.AllowSSH(ctx, req, cidr); err != nil {
			t.Fatalf("AllowSSH(%s): %v", cidr, err)
		}
	}

	removed, err := p.RevokeAllSSH(ctx, req)
	if err != nil {
		t.Fatalf("RevokeAllSSH: %v", err)
	}

	slices.Sort(removed)

	if !slices.Equal(removed, []string{"198.51.100.7/32", "203.0.113.0/24"}) {
		t.Errorf("removed = %v, want both ranges", removed)
	}

	if fw, _ := api.firewallByName("codebox-mybox"); len(fw.Rules) != 0 {
		t.Errorf("firewall still has %d rules", len(fw.Rules))
	}

	removed, err = p.RevokeAllSSH(ctx, req)
	if err != nil || len(removed) != 0 {
		t.Errorf("second RevokeAllSSH = (%v, %v), want nothing removed", removed, err)
	}
}

// TestListSSHRules_ReportsAMissingFirewall guards the most misleading output
// the tool could give: a box with no firewall was reported as "reachable over
// Tailscale only" while every port on its public address was open.
func TestListSSHRules_ReportsAMissingFirewall(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)

	_, err := p.ListSSHRules(context.Background(), existingBox(id))
	if !errors.Is(err, provider.ErrNoFirewall) {
		t.Errorf("ListSSHRules error = %v, want ErrNoFirewall", err)
	}
}

func TestListSSHRules_ReportsADetachedFirewall(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	fwID, _ := strconv.ParseInt(req.Box.ProviderData[KeyFirewallID], 10, 64)
	serverID, _ := strconv.ParseInt(req.Box.ProviderData[KeyServerID], 10, 64)
	api.detach(fwID, serverID)

	if _, err := p.ListSSHRules(context.Background(), req); !errors.Is(err, provider.ErrNoFirewall) {
		t.Errorf("ListSSHRules error = %v, want ErrNoFirewall", err)
	}
}

// TestRevokeSSH_NeverCreatesAFirewall ensures a revoke on an unprotected box
// does not start denying traffic the caller did not ask to change.
func TestRevokeSSH_NeverCreatesAFirewall(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)

	removed, err := p.RevokeSSH(context.Background(), existingBox(id), "203.0.113.7")
	if err != nil || removed {
		t.Errorf("RevokeSSH = (%v, %v), want nothing removed", removed, err)
	}

	if api.firewallCount() != 0 {
		t.Error("RevokeSSH created a firewall")
	}
}

// TestAllowSSH_AttachesAFirewallWhenNoneExists documents that allowing access
// to an unprotected box protects it: the new firewall permits only the range.
func TestAllowSSH_AttachesAFirewallWhenNoneExists(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)
	req := existingBox(id)

	if _, err := p.AllowSSH(context.Background(), req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	rules, err := p.ListSSHRules(context.Background(), req)
	if err != nil {
		t.Fatalf("ListSSHRules: %v", err)
	}

	if len(rules) != 1 || rules[0] != "203.0.113.7/32" {
		t.Errorf("rules = %v, want only the allowed range", rules)
	}
}

// TestAllowSSH_RecordsANewFirewallBeforeWaiting covers an allow whose wait for
// the firewall's actions fails: the firewall existed but was never recorded,
// so later commands could not find it, a second allow failed on its name,
// and 'rm' never deleted it.
func TestAllowSSH_RecordsANewFirewallBeforeWaiting(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)
	req := existingBox(id)

	api.createActionStatus = "error"

	if _, err := p.AllowSSH(context.Background(), req, "203.0.113.7"); err == nil {
		t.Fatal("AllowSSH succeeded although the firewall's action failed")
	}

	fw, ok := api.firewallByName("codebox-mybox")
	if !ok {
		t.Fatal("no firewall was created")
	}

	if got := req.Box.ProviderData[KeyFirewallID]; got != strconv.FormatInt(fw.ID, 10) {
		t.Errorf("firewall_id = %q, want the created firewall %d recorded", got, fw.ID)
	}
}

// TestAllowSSH_LabelsANewFirewallWithTheKey ensures 'up --recreate' can later
// adopt, by name, a firewall that 'firewall allow' had to create.
func TestAllowSSH_LabelsANewFirewallWithTheKey(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)
	req := existingBox(id)
	req.SSHPublicKey = testPublicKey(t)

	if _, err := p.AllowSSH(context.Background(), req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	key, err := provider.KeyID(req.SSHPublicKey)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	if fw, _ := api.firewallByName("codebox-mybox"); fw.Labels[labelKey] != key {
		t.Errorf("firewall labels = %v, want codebox-key=%s", fw.Labels, key)
	}
}
