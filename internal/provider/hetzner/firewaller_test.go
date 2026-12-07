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

	if _, err := provider.AllowSSH(ctx, p, req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	fwID, _ := strconv.ParseInt(req.Box.ProviderData[KeyFirewallID], 10, 64)
	operators := schema.FirewallRule{
		Direction: "in", Protocol: "tcp", Port: hcloud.Ptr("2222"), SourceIPs: []string{"198.51.100.0/24"},
	}
	api.addRule(fwID, operators)

	removed, err := provider.RevokeAllSSH(ctx, p, req)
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

// TestAllowSSH_AttachesAFirewallWhenNoneExists documents that allowing access
// to an unprotected box protects it: the new firewall permits only the range.
// It is labelled with the box's key, so that 'up --recreate' can later adopt
// it by name.
func TestAllowSSH_AttachesAFirewallWhenNoneExists(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", provider.OwnerLabels("mybox", testBoxKeyID))
	req := existingBox(id)
	req.SSHPublicKey = testPublicKey(t)

	if _, err := provider.AllowSSH(context.Background(), p, req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	fw, err := provider.ListSSHRules(context.Background(), p, req)
	if err != nil {
		t.Fatalf("ListSSHRules: %v", err)
	}

	if fw.Attachment != provider.FirewallAttached || !slices.Equal(fw.Sources, []string{"203.0.113.7/32"}) {
		t.Errorf("firewall = %+v, want one attached, allowing only the range", fw)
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
	id := api.addServer("mybox", "running", provider.OwnerLabels("mybox", testBoxKeyID))
	req := existingBox(id)

	api.createActionStatus = "error"

	if _, err := provider.AllowSSH(context.Background(), p, req, "203.0.113.7"); err == nil {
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

// TestFirewall_AttachedByLabelSelector covers a firewall applied to servers
// by a label selector as well as directly. Whatever the selector matches --
// the box's own server included -- the firewall decides who can reach those
// servers too, so it is reported shared and not changed.
func TestFirewall_AttachedByLabelSelector(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	ctx := context.Background()

	if err := p.Up(ctx, req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	fwID, serverID := recorded(t, req.Box, KeyFirewallID), recorded(t, req.Box, KeyServerID)

	api.mu.Lock()
	api.firewalls[fwID].AppliedTo = append(api.firewalls[fwID].AppliedTo, schema.FirewallResource{
		Type:          "label_selector",
		LabelSelector: &schema.FirewallResourceLabelSelector{Selector: "env=dev"},
		AppliedToResources: []schema.FirewallResource{
			{Type: "server", Server: &schema.FirewallResourceServer{ID: serverID}},
		},
	})
	api.mu.Unlock()

	if fw, err := provider.ListSSHRules(ctx, p, req); err != nil || fw.Attachment != provider.FirewallShared {
		t.Errorf("ListSSHRules = (%+v, %v), want the firewall reported shared", fw, err)
	}

	if _, err := provider.AllowSSH(ctx, p, req, "203.0.113.7"); !errors.Is(err, provider.ErrSharedFirewall) {
		t.Errorf("AllowSSH = %v, want ErrSharedFirewall", err)
	}

	// A rebuild would rewrite codebox's rule, with --no-tailscale to admit a
	// public range, for every server the selector matches: it is refused
	// before the server is destroyed, and the create refuses it before it
	// creates anything, even the SSH key the box has lost meanwhile.
	req.AllowedSSHCIDRs = []string{"203.0.113.7/32"}

	if err := p.CheckRebuild(ctx, req); !errors.Is(err, provider.ErrSharedFirewall) {
		t.Errorf("CheckRebuild = %v, want ErrSharedFirewall", err)
	}

	if err := p.DestroyVM(ctx, req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	api.mu.Lock()
	delete(api.sshKeys, recorded(t, req.Box, KeySSHKeyID))
	api.mu.Unlock()

	writes := api.writeCount()

	if err := p.Up(ctx, req); !errors.Is(err, provider.ErrSharedFirewall) {
		t.Errorf("creating Up = %v, want ErrSharedFirewall", err)
	}

	if api.writeCount() != writes {
		t.Error("a create behind a shared firewall changed something before refusing it")
	}
}
