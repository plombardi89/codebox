package azure

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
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

// TestCurrentSSHCIDRs_TranslatesLegacyWildcard covers boxes created before the
// deny-by-default change, whose rule carries SourceAddressPrefix "*".
// NormaliseCIDR rejects "*", so without translating it here, 'firewall revoke
// --all' errored on the very value ListSSHRules had just returned, leaving no
// way to close a legacy box short of recreating it.
func TestCurrentSSHCIDRs_TranslatesLegacyWildcard(t *testing.T) {
	t.Parallel()

	nsg := &armnetwork.SecurityGroup{Properties: &armnetwork.SecurityGroupPropertiesFormat{
		SecurityRules: []*armnetwork.SecurityRule{{
			Name: to.Ptr(sshRuleName),
			Properties: &armnetwork.SecurityRulePropertiesFormat{
				SourceAddressPrefix: to.Ptr("*"),
			},
		}},
	}}

	got := currentSSHCIDRs(nsg)
	if len(got) != 1 {
		t.Fatalf("got %d ranges, want 1", len(got))
	}

	if got[0] != "0.0.0.0/0" {
		t.Errorf(`legacy "*" rendered as %q, want 0.0.0.0/0 so revoke can act on it`, got[0])
	}
}
