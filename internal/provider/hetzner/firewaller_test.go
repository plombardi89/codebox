package hetzner

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/hetznercloud/hcloud-go/v2/hcloud/schema"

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

// TestFirewaller_LeavesAnOperatorsSSHPortRule covers a rule an operator added
// to the box's firewall for inbound TCP to the SSH port, the shape of
// codebox's own. Only the rule carrying codebox's description is codebox's:
// the operator's must survive revoking every allowance and rebuilding the
// box, which replaces codebox's.
func TestFirewaller_LeavesAnOperatorsSSHPortRule(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	ctx := context.Background()

	if err := p.Up(ctx, req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if _, err := p.AllowSSH(ctx, req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	fwID, _ := strconv.ParseInt(req.Box.ProviderData[KeyFirewallID], 10, 64)
	operators := schema.FirewallRule{
		Direction: "in", Protocol: "tcp", Port: hcloud.Ptr("2222"), SourceIPs: []string{"198.51.100.0/24"},
	}
	api.addRule(fwID, operators)

	removed, err := p.RevokeAllSSH(ctx, req)
	if err != nil || !slices.Equal(removed, []string{"203.0.113.7/32"}) {
		t.Errorf("RevokeAllSSH = (%v, %v), want only codebox's allowance removed", removed, err)
	}

	// Rebuild with an allowance, as 'up --recreate' of a --no-tailscale box
	// does.
	if err := p.DestroyVM(ctx, req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	req.AllowedSSHCIDRs = []string{"192.0.2.0/24"}

	if err := p.Up(ctx, req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	codeboxs := schema.FirewallRule{
		Direction: "in", Protocol: "tcp", Port: hcloud.Ptr("2222"), SourceIPs: []string{"192.0.2.0/24"},
		Description: hcloud.Ptr(sshRuleDescription),
	}

	if fw, _ := api.firewall(fwID); !reflect.DeepEqual(fw.Rules, []schema.FirewallRule{operators, codeboxs}) {
		t.Errorf("rules = %+v, want the operator's followed by codebox's for the new range", fw.Rules)
	}
}

// TestAllowSSH_ReattachesADetachedFirewall covers allowing a range the box's
// firewall already holds after the firewall was detached in the console. The
// rule has no effect while the firewall protects nothing, which 'firewall ls'
// reports, so the allow must attach the firewall even though it adds nothing.
func TestAllowSSH_ReattachesADetachedFirewall(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	ctx := context.Background()

	if err := p.Up(ctx, req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if _, err := p.AllowSSH(ctx, req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	fwID, _ := strconv.ParseInt(req.Box.ProviderData[KeyFirewallID], 10, 64)
	serverID := recordedServerID(req.Box)
	api.detach(fwID, serverID)

	added, err := p.AllowSSH(ctx, req, "203.0.113.7")
	if err != nil || added {
		t.Fatalf("AllowSSH = (%v, %v), want not added: the range was already allowed", added, err)
	}

	if fw, _ := api.firewall(fwID); len(fw.AppliedTo) != 1 || fw.AppliedTo[0].Server.ID != serverID {
		t.Errorf("firewall applied to %+v, want the box's server", fw.AppliedTo)
	}
}

// TestAllowSSH_AttachesAFirewallWhenNoneExists documents that allowing access
// to an unprotected box protects it: the new firewall permits only the range.
// It is labelled with the box's key, so that 'up --recreate' can later adopt
// it by name.
func TestAllowSSH_AttachesAFirewallWhenNoneExists(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)
	req := existingBox(id)
	req.SSHPublicKey = testPublicKey(t)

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

	if fw, _ := api.firewallByName("codebox-mybox"); !maps.Equal(fw.Labels, ownLabels(t, req)) {
		t.Errorf("firewall labels = %v, want %v", fw.Labels, ownLabels(t, req))
	}
}

// TestAllowSSH_RecordsANewFirewallBeforeWaiting covers an allow whose wait for
// the firewall's actions fails. The firewall exists by then and must be
// recorded: otherwise later commands cannot find it, a second allow fails on
// its name, and 'rm' never deletes it.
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
