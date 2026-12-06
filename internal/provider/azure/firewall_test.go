package azure

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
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

	added, err := p.AllowSSH(ctx, req, "203.0.113.7")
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

	added, err = p.AllowSSH(ctx, req, rangeA)
	if err != nil || added {
		t.Errorf("repeated AllowSSH = (%v, %v), want not added", added, err)
	}

	if _, err := p.AllowSSH(ctx, req, rangeB); err != nil {
		t.Fatalf("second AllowSSH: %v", err)
	}

	// Azure accepts a single prefix or a list, but never both on one rule.
	got := ruleSources(nsgRules(t, f, rg)[sshRuleName])
	if want := []string{"list " + rangeA, "list " + rangeB}; !slices.Equal(got, want) {
		t.Errorf("SSH rule sources = %v, want %v", got, want)
	}

	if listed, err := p.ListSSHRules(ctx, req); err != nil || !slices.Equal(listed, []string{rangeA, rangeB}) {
		t.Errorf("ListSSHRules = (%v, %v), want [%s %s]", listed, err, rangeA, rangeB)
	}

	removed, err := p.RevokeSSH(ctx, req, "192.0.2.1")
	if err != nil || removed {
		t.Errorf("RevokeSSH of an absent range = (%v, %v), want not removed", removed, err)
	}

	if revoked, err := p.RevokeAllSSH(ctx, req); err != nil || len(revoked) != 2 {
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

	removed, err := p.RevokeSSH(context.Background(), req, "203.0.113.7/32")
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

	removed, err := p.RevokeAllSSH(context.Background(), req)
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

	if _, err := p.AllowSSH(context.Background(), req, "203.0.113.7"); err != nil {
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

// TestFirewaller_DetachedNSG covers a security group removed from the box's
// NIC. The box's public IP is Standard SKU, which admits no inbound traffic
// that no attached group allows, so the group's rules no longer apply and
// listing must report no allowances -- neither those rules, nor no firewall,
// which would read as every port being reachable. Allowing a range must
// attach the group again, even when the range is already allowed.
func TestFirewaller_DetachedNSG(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]
	ctx := context.Background()

	f.detachNSG(rg)

	if rules, err := p.ListSSHRules(ctx, req); err != nil || len(rules) != 0 {
		t.Errorf("ListSSHRules = (%v, %v), want no allowances for a detached group", rules, err)
	}

	if _, err := p.AllowSSH(ctx, req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	if rules, err := p.ListSSHRules(ctx, req); err != nil || len(rules) != 1 {
		t.Fatalf("ListSSHRules after allow = (%v, %v), want the new allowance on an attached group", rules, err)
	}

	f.detachNSG(rg)

	if rules, err := p.ListSSHRules(ctx, req); err != nil || len(rules) != 0 {
		t.Errorf("ListSSHRules = (%v, %v), want none: the detached group's rule does not apply", rules, err)
	}

	if added, err := p.AllowSSH(ctx, req, "203.0.113.7"); err != nil || added {
		t.Fatalf("AllowSSH again = (%v, %v), want nothing added", added, err)
	}

	if rules, err := p.ListSSHRules(ctx, req); err != nil || len(rules) != 1 {
		t.Errorf("ListSSHRules = (%v, %v), want the allowance: the group was not attached", rules, err)
	}
}

// TestListSSHRules_MissingNSG covers a box whose security group was deleted.
// With no group, its Standard SKU public IP admits no inbound traffic at all,
// so it has no allowances -- not no firewall, which would read as every port
// being reachable. A group that cannot be read is another matter: what it
// allows is unknown, and that is an error.
func TestListSSHRules_MissingNSG(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	ctx := context.Background()

	f.deleteNSG(req.Box.ProviderData[KeyResourceGroup])

	if rules, err := p.ListSSHRules(ctx, req); err != nil || len(rules) != 0 {
		t.Errorf("ListSSHRules = (%v, %v), want no allowances", rules, err)
	}

	f.failOn("SecurityGroupsClient.Get", http.StatusForbidden)

	if rules, err := p.ListSSHRules(ctx, req); err == nil {
		t.Errorf("ListSSHRules = (%v, nil) for a group that cannot be read, want an error", rules)
	}
}
