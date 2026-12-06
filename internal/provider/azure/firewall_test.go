package azure

import (
	"context"
	"errors"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"

	"github.com/plombardi89/codebox/internal/provider"
)

// TestSSHSecurityRules_EmptyMeansDenyAll is the central security property of
// the Tailscale-first model. An NSG denies inbound traffic no rule permits, so
// emitting no rules is deny-all.
//
// The previous implementation always emitted a rule with
// SourceAddressPrefix "*", which matches every source address, for any
// identity that was not @microsoft.com.
func TestSSHSecurityRules_EmptyMeansDenyAll(t *testing.T) {
	t.Parallel()

	if rules := sshSecurityRules(nil); len(rules) != 0 {
		t.Errorf("sshSecurityRules(nil) produced %d rules, want none (deny all)", len(rules))
	}

	if rules := sshSecurityRules([]string{}); len(rules) != 0 {
		t.Errorf("sshSecurityRules(empty) produced %d rules, want none (deny all)", len(rules))
	}
}

// TestSSHSecurityRules_NeverEmitsWildcardSource guards against reintroducing
// the wide-open default.
func TestSSHSecurityRules_NeverEmitsWildcardSource(t *testing.T) {
	t.Parallel()

	rules := sshSecurityRules([]string{"203.0.113.7/32"})
	if len(rules) != 1 {
		t.Fatalf("got %d rules, want 1", len(rules))
	}

	props := rules[0].Properties
	if props.SourceAddressPrefix != nil && *props.SourceAddressPrefix == "*" {
		t.Error(`SourceAddressPrefix is "*", which opens the box to the entire internet`)
	}

	if got := *props.SourceAddressPrefix; got != "203.0.113.7/32" {
		t.Errorf("SourceAddressPrefix = %q, want the requested range", got)
	}
}

func TestSSHSecurityRules_MultipleRangesUsePrefixList(t *testing.T) {
	t.Parallel()

	// Azure accepts a single prefix or a list, but never both on one rule.
	rules := sshSecurityRules([]string{"203.0.113.0/24", "198.51.100.0/24"})
	if len(rules) != 1 {
		t.Fatalf("got %d rules, want 1", len(rules))
	}

	props := rules[0].Properties
	if props.SourceAddressPrefix != nil {
		t.Error("both SourceAddressPrefix and SourceAddressPrefixes were set; Azure rejects that")
	}

	if len(props.SourceAddressPrefixes) != 2 {
		t.Errorf("got %d source prefixes, want 2", len(props.SourceAddressPrefixes))
	}
}

func TestSSHSecurityRules_TargetsTheCodeboxSSHPort(t *testing.T) {
	t.Parallel()

	rules := sshSecurityRules([]string{"203.0.113.7/32"})
	if got := *rules[0].Properties.DestinationPortRange; got != "2222" {
		t.Errorf("DestinationPortRange = %q, want 2222", got)
	}
}

func TestCurrentSSHCIDRs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		nsg  *armnetwork.SecurityGroup
		want int
	}{
		{name: "nil group", nsg: nil, want: 0},
		{name: "no properties", nsg: &armnetwork.SecurityGroup{}, want: 0},
		{
			name: "single prefix",
			nsg: &armnetwork.SecurityGroup{Properties: &armnetwork.SecurityGroupPropertiesFormat{
				SecurityRules: []*armnetwork.SecurityRule{{
					Name: to.Ptr(sshRuleName),
					Properties: &armnetwork.SecurityRulePropertiesFormat{
						SourceAddressPrefix: to.Ptr("203.0.113.7/32"),
					},
				}},
			}},
			want: 1,
		},
		{
			name: "prefix list",
			nsg: &armnetwork.SecurityGroup{Properties: &armnetwork.SecurityGroupPropertiesFormat{
				SecurityRules: []*armnetwork.SecurityRule{{
					Name: to.Ptr(sshRuleName),
					Properties: &armnetwork.SecurityRulePropertiesFormat{
						SourceAddressPrefixes: to.SliceOfPtrs("203.0.113.0/24", "198.51.100.0/24"),
					},
				}},
			}},
			want: 2,
		},
		{
			name: "unrelated rules are ignored",
			nsg: &armnetwork.SecurityGroup{Properties: &armnetwork.SecurityGroupPropertiesFormat{
				SecurityRules: []*armnetwork.SecurityRule{{
					Name: to.Ptr("allow-http"),
					Properties: &armnetwork.SecurityRulePropertiesFormat{
						SourceAddressPrefix: to.Ptr("*"),
					},
				}},
			}},
			want: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := len(currentSSHCIDRs(tt.nsg)); got != tt.want {
				t.Errorf("currentSSHCIDRs() returned %d ranges, want %d", got, tt.want)
			}
		})
	}
}

// TestSSHSecurityRules_RoundTrip confirms rules produced here are readable by
// currentSSHCIDRs, which is what allow and revoke rely on.
func TestSSHSecurityRules_RoundTrip(t *testing.T) {
	t.Parallel()

	for _, want := range [][]string{
		{"203.0.113.7/32"},
		{"203.0.113.0/24", "198.51.100.0/24"},
	} {
		nsg := &armnetwork.SecurityGroup{Properties: &armnetwork.SecurityGroupPropertiesFormat{
			SecurityRules: sshSecurityRules(want),
		}}

		got := currentSSHCIDRs(nsg)
		if len(got) != len(want) {
			t.Fatalf("round trip produced %v, want %v", got, want)
		}

		for i := range want {
			if got[i] != want[i] {
				t.Errorf("round trip produced %v, want %v", got, want)
			}
		}
	}
}

// TestMergeSSHRules_PreservesForeignRules is the regression test for a
// firewall tool destroying rules it does not own. setSSHRules sends the whole
// collection to BeginCreateOrUpdate, so sending only the SSH rule deleted
// every other rule in the group.
func TestMergeSSHRules_PreservesForeignRules(t *testing.T) {
	t.Parallel()

	foreign := &armnetwork.SecurityRule{
		Name: to.Ptr("allow-https"),
		Properties: &armnetwork.SecurityRulePropertiesFormat{
			DestinationPortRange: to.Ptr("443"),
			SourceAddressPrefix:  to.Ptr("*"),
		},
	}

	nsg := &armnetwork.SecurityGroup{Properties: &armnetwork.SecurityGroupPropertiesFormat{
		SecurityRules: []*armnetwork.SecurityRule{
			foreign,
			{
				Name: to.Ptr(sshRuleName),
				Properties: &armnetwork.SecurityRulePropertiesFormat{
					SourceAddressPrefix: to.Ptr("198.51.100.0/24"),
				},
			},
		},
	}}

	merged := mergeSSHRules(nsg, []string{"203.0.113.7/32"})

	var sawForeign, sawSSH bool

	for _, r := range merged {
		switch *r.Name {
		case "allow-https":
			sawForeign = true

			if got := *r.Properties.DestinationPortRange; got != "443" {
				t.Errorf("foreign rule was altered: port = %q, want 443", got)
			}
		case sshRuleName:
			sawSSH = true

			if got := *r.Properties.SourceAddressPrefix; got != "203.0.113.7/32" {
				t.Errorf("SSH rule = %q, want the new range", got)
			}
		}
	}

	if !sawForeign {
		t.Error("the operator's allow-https rule was deleted")
	}

	if !sawSSH {
		t.Error("the codebox SSH rule is missing from the merged set")
	}

	if len(merged) != 2 {
		t.Errorf("merged set has %d rules, want 2 (one foreign, one SSH)", len(merged))
	}
}

// TestMergeSSHRules_RevokeToEmptyKeepsForeignRules covers revoke --all, which
// must close SSH without taking the rest of the group with it.
func TestMergeSSHRules_RevokeToEmptyKeepsForeignRules(t *testing.T) {
	t.Parallel()

	nsg := &armnetwork.SecurityGroup{Properties: &armnetwork.SecurityGroupPropertiesFormat{
		SecurityRules: []*armnetwork.SecurityRule{
			{Name: to.Ptr("allow-https"), Properties: &armnetwork.SecurityRulePropertiesFormat{}},
			{Name: to.Ptr(sshRuleName), Properties: &armnetwork.SecurityRulePropertiesFormat{
				SourceAddressPrefix: to.Ptr("203.0.113.7/32"),
			}},
		},
	}}

	merged := mergeSSHRules(nsg, nil)

	if len(merged) != 1 || *merged[0].Name != "allow-https" {
		t.Errorf("revoke-to-empty produced %d rules, want only the foreign one", len(merged))
	}
}

func TestFirewaller_ReportsWhatChanged(t *testing.T) {
	t.Parallel()

	p, _ := newTestProvider(t)
	req := upBox(t, p)
	ctx := context.Background()

	added, err := p.AllowSSH(ctx, req, "203.0.113.7")
	if err != nil || !added {
		t.Fatalf("first AllowSSH = (%v, %v), want added", added, err)
	}

	added, err = p.AllowSSH(ctx, req, "203.0.113.7/32")
	if err != nil || added {
		t.Errorf("repeated AllowSSH = (%v, %v), want not added", added, err)
	}

	removed, err := p.RevokeSSH(ctx, req, "198.51.100.1")
	if err != nil || removed {
		t.Errorf("RevokeSSH of an absent range = (%v, %v), want not removed", removed, err)
	}
}

// TestRevokeSSH_MatchesNonCanonicalEntries covers a rule edited in the portal
// to "203.0.113.7" rather than "203.0.113.7/32". Comparing raw strings made
// the revoke do nothing while the CLI reported success.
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
// its existing group: the NSG was rewritten with only the SSH rule, which
// deleted every rule an operator had added.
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

// TestListSSHRules_ReportsADetachedNSG covers a security group removed from
// the box's NIC: Azure then lets all inbound traffic in, but its rules were
// listed as if they still applied.
func TestListSSHRules_ReportsADetachedNSG(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)

	if _, err := p.ListSSHRules(context.Background(), req); err != nil {
		t.Fatalf("ListSSHRules on an attached group: %v", err)
	}

	f.detachNSG(req.Box.ProviderData[KeyResourceGroup])

	if _, err := p.ListSSHRules(context.Background(), req); !errors.Is(err, provider.ErrNoFirewall) {
		t.Errorf("ListSSHRules error = %v, want ErrNoFirewall for a detached group", err)
	}
}

// TestAllowSSH_AttachesADetachedNSG covers what 'firewall ls' advises for a
// detached group: 'firewall allow' edited the group but left it attached to
// nothing, so it still protected nothing.
func TestAllowSSH_AttachesADetachedNSG(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	f.detachNSG(req.Box.ProviderData[KeyResourceGroup])

	if _, err := p.AllowSSH(context.Background(), req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	rules, err := p.ListSSHRules(context.Background(), req)
	if err != nil {
		t.Fatalf("ListSSHRules after allow: %v; the group is still detached", err)
	}

	if len(rules) != 1 {
		t.Errorf("rules = %v, want the new allowance", rules)
	}

	// Allowing a range already allowed attaches the group too.
	f.detachNSG(req.Box.ProviderData[KeyResourceGroup])

	if added, err := p.AllowSSH(context.Background(), req, "203.0.113.7"); err != nil || added {
		t.Fatalf("AllowSSH again = (%v, %v), want nothing added", added, err)
	}

	if _, err := p.ListSSHRules(context.Background(), req); err != nil {
		t.Errorf("ListSSHRules: %v; the group was not attached", err)
	}
}
