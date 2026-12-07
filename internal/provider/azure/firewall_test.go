package azure

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"

	"github.com/plombardi89/codebox/internal/provider"
)

// TestFirewaller_ReportsWhatChanged drives the firewall as 'codebox firewall'
// does, beside a rule an operator added in the portal. The NSG update
// replaces the whole rule collection, so every write must carry the
// operator's rule along, and codebox's rule must only ever admit the
// requested ranges.
func TestFirewaller_ReportsWhatChanged(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]
	ctx := context.Background()

	const rangeA, rangeB = "203.0.113.7/32", "198.51.100.0/24"

	addNSGRule(t, f, rg, &armnetwork.SecurityRule{
		Name: to.Ptr("operator-https"),
		Properties: &armnetwork.SecurityRulePropertiesFormat{
			DestinationPortRange: to.Ptr("443"),
			SourceAddressPrefix:  to.Ptr("*"),
		},
	})

	added, err := provider.AllowSSH(ctx, p, req, "203.0.113.7")
	if err != nil || !added {
		t.Fatalf("first AllowSSH = (%v, %v), want added", added, err)
	}

	rules := nsgRules(t, f, rg)

	ssh := rules[sshRuleName]
	if ssh == nil || len(rules) != 2 {
		t.Fatalf("rules = %v, want the operator's rule and one codebox SSH rule", slices.Sorted(maps.Keys(rules)))
	}

	if got := ruleSources(ssh); !slices.Equal(got, []string{"prefix " + rangeA}) {
		t.Errorf("SSH rule sources = %v, want only %s, never \"*\"", got, rangeA)
	}

	if *ssh.DestinationPortRange != "2222" || *ssh.Direction != armnetwork.SecurityRuleDirectionInbound ||
		*ssh.Access != armnetwork.SecurityRuleAccessAllow {
		t.Errorf("SSH rule = %s %s port %s, want inbound allow to port 2222",
			*ssh.Direction, *ssh.Access, *ssh.DestinationPortRange)
	}

	if op := rules["operator-https"]; op == nil || *op.DestinationPortRange != "443" || *op.SourceAddressPrefix != "*" {
		t.Error("the operator's rule was changed or deleted")
	}

	added, err = provider.AllowSSH(ctx, p, req, rangeA)
	if err != nil || added {
		t.Errorf("repeated AllowSSH = (%v, %v), want not added", added, err)
	}

	if _, err := provider.AllowSSH(ctx, p, req, rangeB); err != nil {
		t.Fatalf("second AllowSSH: %v", err)
	}

	// Azure accepts a single prefix or a list, but never both on one rule.
	got := ruleSources(nsgRules(t, f, rg)[sshRuleName])
	if want := []string{"list " + rangeA, "list " + rangeB}; !slices.Equal(got, want) {
		t.Errorf("SSH rule sources = %v, want %v", got, want)
	}

	if fw, err := provider.ListSSHRules(ctx, p, req); err != nil || !slices.Equal(fw.Sources, []string{rangeA, rangeB}) {
		t.Errorf("ListSSHRules = (%+v, %v), want [%s %s]", fw, err, rangeA, rangeB)
	}

	removed, err := provider.RevokeSSH(ctx, p, req, "192.0.2.1")
	if err != nil || removed {
		t.Errorf("RevokeSSH of an absent range = (%v, %v), want not removed", removed, err)
	}

	if revoked, err := provider.RevokeAllSSH(ctx, p, req); err != nil || len(revoked) != 2 {
		t.Errorf("RevokeAllSSH = (%v, %v), want both ranges revoked", revoked, err)
	}

	if rules := nsgRules(t, f, rg); len(rules) != 1 || rules["operator-https"] == nil {
		t.Errorf("rules after RevokeAllSSH = %v, want only the operator's", slices.Sorted(maps.Keys(rules)))
	}
}

// ruleSources lists a rule's single source prefix and its prefix list.
func ruleSources(r *armnetwork.SecurityRulePropertiesFormat) []string {
	var out []string

	if r.SourceAddressPrefix != nil {
		out = append(out, "prefix "+*r.SourceAddressPrefix)
	}

	for _, p := range r.SourceAddressPrefixes {
		out = append(out, "list "+*p)
	}

	return out
}

// nsgRules returns the box's NSG rules by name, failing on a duplicate name.
func nsgRules(t *testing.T, f *fakeAzure, rg string) map[string]*armnetwork.SecurityRulePropertiesFormat {
	t.Helper()

	nsg, ok := f.nsg(rg)
	if !ok {
		t.Fatal("NSG not found")
	}

	rules := map[string]*armnetwork.SecurityRulePropertiesFormat{}

	for _, r := range nsg.Properties.SecurityRules {
		if _, dup := rules[*r.Name]; dup {
			t.Fatalf("the NSG has more than one rule named %q", *r.Name)
		}

		rules[*r.Name] = r.Properties
	}

	return rules
}

// TestRevokeSSH_MatchesNonCanonicalEntries covers a rule edited in the portal
// to "203.0.113.7" rather than "203.0.113.7/32": the revoke must remove it,
// not do nothing while the CLI reports success.
func TestRevokeSSH_MatchesNonCanonicalEntries(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	setNSGSources(t, f, rg, "203.0.113.7")

	removed, err := provider.RevokeSSH(context.Background(), p, req, "203.0.113.7/32")
	if err != nil || !removed {
		t.Fatalf("RevokeSSH = (%v, %v), want the non-canonical entry removed", removed, err)
	}

	if nsg, _ := f.nsg(rg); len(nsg.Properties.SecurityRules) != 0 {
		t.Errorf("NSG still has %d rules", len(nsg.Properties.SecurityRules))
	}
}

// TestRevokeAllSSH_RemovesSourcesThatAreNotCIDRs ensures '--all' can close a
// rule whatever its sources are, such as "*" set by hand in the portal.
func TestRevokeAllSSH_RemovesSourcesThatAreNotCIDRs(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	setNSGSources(t, f, rg, "*")

	removed, err := provider.RevokeAllSSH(context.Background(), p, req)
	if err != nil {
		t.Fatalf("RevokeAllSSH: %v", err)
	}

	if len(removed) != 1 || removed[0] != "*" {
		t.Errorf("removed = %v, want [*]", removed)
	}

	if nsg, _ := f.nsg(rg); len(nsg.Properties.SecurityRules) != 0 {
		t.Errorf("NSG still has %d rules", len(nsg.Properties.SecurityRules))
	}
}

// setNSGSources replaces the codebox SSH rule's sources, as an operator
// editing it in the portal would.
func setNSGSources(t *testing.T, f *fakeAzure, rg string, sources ...string) {
	t.Helper()

	nsg, ok := f.nsg(rg)
	if !ok {
		t.Fatal("NSG not found")
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	nsg.Properties.SecurityRules = sshSecurityRules(sources)
}

// TestUp_RebuildKeepsRulesCodeboxDoesNotOwn covers rebuilding the VM inside
// its existing group: rewriting the NSG with only the SSH rule would delete
// every rule an operator had added.
func TestUp_RebuildKeepsRulesCodeboxDoesNotOwn(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	if _, err := provider.AllowSSH(context.Background(), p, req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	addNSGRule(t, f, rg, &armnetwork.SecurityRule{
		Name: to.Ptr("operator-https"),
		Properties: &armnetwork.SecurityRulePropertiesFormat{
			Priority:             to.Ptr(int32(200)),
			DestinationPortRange: to.Ptr("443"),
			SourceAddressPrefix:  to.Ptr("*"),
		},
	})

	f.deleteVM(rg)

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("rebuilding Up: %v", err)
	}

	nsg, _ := f.nsg(rg)

	var names []string
	for _, r := range nsg.Properties.SecurityRules {
		names = append(names, *r.Name)
	}

	if len(names) != 1 || names[0] != "operator-https" {
		t.Errorf("rules after rebuild = %v, want only the operator's rule: "+
			"it must survive, and codebox's SSH rule must be reset to the default", names)
	}
}

// addNSGRule adds a rule to the box's NSG, as an operator would in the portal.
func addNSGRule(t *testing.T, f *fakeAzure, rg string, rule *armnetwork.SecurityRule) {
	t.Helper()

	nsg, ok := f.nsg(rg)
	if !ok {
		t.Fatal("NSG not found")
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	nsg.Properties.SecurityRules = append(nsg.Properties.SecurityRules, rule)
}

// TestListSSHRules_MissingNSG covers a box whose security group cannot be
// read: what it allows is unknown, and that is an error, not a missing group.
func TestListSSHRules_MissingNSG(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)

	f.failOn("SecurityGroupsClient.Get", http.StatusForbidden)

	if fw, err := provider.ListSSHRules(context.Background(), p, req); err == nil {
		t.Errorf("ListSSHRules = (%+v, nil) for a group that cannot be read, want an error", fw)
	}
}

// TestFirewall_SharedNSG covers configurations in which the box's security
// group is not the box's alone: attached to another VM's interface or to a
// subnet, or replaced on the box's interface by another group. Changing its
// rules would change who can reach something else, and attaching it would
// replace that other group, so it is reported shared, and not changed.
func TestFirewall_SharedNSG(t *testing.T) {
	t.Parallel()

	for name, share := range map[string]func(f *fakeAzure, rg string){
		"another VM's interface": func(f *fakeAzure, rg string) {
			f.attachNSGTo(rg, armID("other", "Microsoft.Network/networkInterfaces", "other"), "")
		},
		"a subnet": func(f *fakeAzure, rg string) {
			f.attachNSGTo(rg, "", armID(rg, "Microsoft.Network/virtualNetworks", resourceName)+"/subnets/default")
		},
		"another group in its place": func(f *fakeAzure, rg string) {
			f.pointNICAt(rg, armID(rg, "Microsoft.Network/networkSecurityGroups", "operators"))
		},
		"another group in place of a deleted one": func(f *fakeAzure, rg string) {
			f.deleteNSG(rg)
			f.pointNICAt(rg, armID(rg, "Microsoft.Network/networkSecurityGroups", "operators"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			req := upBox(t, p)
			ctx := context.Background()

			share(f, req.Box.ProviderData[KeyResourceGroup])

			calls := f.callCount()

			if fw, err := provider.ListSSHRules(ctx, p, req); err != nil || fw.Attachment != provider.FirewallShared {
				t.Errorf("ListSSHRules = (%+v, %v), want the group reported shared", fw, err)
			}

			if _, err := provider.AllowSSH(ctx, p, req, "203.0.113.7"); !errors.Is(err, provider.ErrSharedFirewall) {
				t.Errorf("AllowSSH = %v, want ErrSharedFirewall", err)
			}

			// A rebuild, with --no-tailscale, would write a public range into
			// the group, and attach it to the box's interface.
			req.AllowedSSHCIDRs = []string{"203.0.113.7/32"}

			if err := p.CheckRebuild(ctx, req); !errors.Is(err, provider.ErrSharedFirewall) {
				t.Errorf("CheckRebuild = %v, want ErrSharedFirewall", err)
			}

			f.deleteVM(req.Box.ProviderData[KeyResourceGroup])

			if err := p.Up(ctx, req); !errors.Is(err, provider.ErrSharedFirewall) {
				t.Errorf("creating Up = %v, want ErrSharedFirewall", err)
			}

			for _, call := range f.callsSince(calls) {
				if strings.HasSuffix(call, "CreateOrUpdate") {
					t.Errorf("%s was called on a shared group", call)
				}
			}
		})
	}
}

// TestUp_RechecksTheGroupBeforeAttachingIt covers a box's security group
// shared while its VM is being created, after codebox's rule was written but
// before the group is associated with the box's network interface: the
// association would replace the group the interface goes through, so the
// create refuses it.
func TestUp_RechecksTheGroupBeforeAttachingIt(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]
	ctx := context.Background()

	f.deleteVM(rg)
	f.before("PublicIPAddressesClient.BeginCreateOrUpdate", func() {
		f.pointNICAt(rg, armID(rg, "Microsoft.Network/networkSecurityGroups", "operators"))
	})

	calls := f.callCount()

	if err := p.Up(ctx, req); !errors.Is(err, provider.ErrSharedFirewall) {
		t.Fatalf("Up = %v, want ErrSharedFirewall", err)
	}

	if slices.Contains(f.callsSince(calls), "InterfacesClient.BeginCreateOrUpdate") {
		t.Error("the box's network interface was pointed at its group, in place of the one it went through")
	}
}
