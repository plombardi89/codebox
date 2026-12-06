package hetzner

import (
	"net"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
)

// TestSSHRules_EmptyMeansDenyAll is the central security property. A Hetzner
// firewall with no inbound rules denies all inbound traffic.
//
// Hetzner servers previously had no firewall resource at all, so every port on
// the public address was reachable and the only protection was in-guest
// firewalld, which cloud-init does not configure until after a full package
// upgrade completes.
func TestSSHRules_EmptyMeansDenyAll(t *testing.T) {
	t.Parallel()

	if rules := sshRules(nil); len(rules) != 0 {
		t.Errorf("sshRules(nil) produced %d rules, want none (deny all)", len(rules))
	}

	if rules := sshRules([]string{}); len(rules) != 0 {
		t.Errorf("sshRules(empty) produced %d rules, want none (deny all)", len(rules))
	}
}

// TestSSHRules_InvalidCIDRsDoNotWidenAccess is a fail-closed check: garbage
// input must never degrade into an allow-all rule.
func TestSSHRules_InvalidCIDRsDoNotWidenAccess(t *testing.T) {
	t.Parallel()

	if rules := sshRules([]string{"not-a-cidr", ""}); len(rules) != 0 {
		t.Errorf("sshRules with only invalid input produced %d rules, want none", len(rules))
	}
}

func TestSSHRules_BuildsInboundTCPRule(t *testing.T) {
	t.Parallel()

	rules := sshRules([]string{"203.0.113.0/24"})
	if len(rules) != 1 {
		t.Fatalf("got %d rules, want 1", len(rules))
	}

	r := rules[0]

	if r.Direction != hcloud.FirewallRuleDirectionIn {
		t.Errorf("Direction = %v, want inbound", r.Direction)
	}

	if r.Protocol != hcloud.FirewallRuleProtocolTCP {
		t.Errorf("Protocol = %v, want tcp", r.Protocol)
	}

	if r.Port == nil || *r.Port != "2222" {
		t.Errorf("Port = %v, want 2222", r.Port)
	}

	if len(r.SourceIPs) != 1 {
		t.Fatalf("got %d source ranges, want 1", len(r.SourceIPs))
	}

	if got := r.SourceIPs[0].String(); got != "203.0.113.0/24" {
		t.Errorf("SourceIPs[0] = %q, want 203.0.113.0/24", got)
	}
}

func TestSSHRules_MultipleRanges(t *testing.T) {
	t.Parallel()

	rules := sshRules([]string{"203.0.113.0/24", "198.51.100.0/24"})
	if len(rules) != 1 {
		t.Fatalf("got %d rules, want 1", len(rules))
	}

	if len(rules[0].SourceIPs) != 2 {
		t.Errorf("got %d source ranges, want 2", len(rules[0].SourceIPs))
	}
}

func TestFirewallName(t *testing.T) {
	t.Parallel()

	if got := firewallName("mybox"); got != "codebox-mybox" {
		t.Errorf("firewallName(\"mybox\") = %q, want codebox-mybox", got)
	}
}

// TestCurrentSSHCIDRs_RoundTrip confirms rules built here are readable back,
// which allow and revoke depend on.
func TestCurrentSSHCIDRs_RoundTrip(t *testing.T) {
	t.Parallel()

	want := []string{"203.0.113.0/24", "198.51.100.0/24"}

	fw := &hcloud.Firewall{Rules: sshRules(want)}

	got := currentSSHCIDRs(fw)
	if len(got) != len(want) {
		t.Fatalf("round trip produced %v, want %v", got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Errorf("round trip produced %v, want %v", got, want)
		}
	}
}

func TestCurrentSSHCIDRs_NilFirewall(t *testing.T) {
	t.Parallel()

	if got := currentSSHCIDRs(nil); got != nil {
		t.Errorf("currentSSHCIDRs(nil) = %v, want nil", got)
	}
}

// TestMergeSSHRules_PreservesForeignRules is the regression test for a
// firewall tool destroying rules it does not own. currentSSHCIDRs harvested
// sources from every inbound rule, and ensureFirewall then rebuilt a single
// TCP/2222 rule from that list -- so an operator's port-443 rule was deleted
// and its source reincarnated as an SSH allowance.
func TestMergeSSHRules_PreservesForeignRules(t *testing.T) {
	t.Parallel()

	httpsPort := "443"

	_, wideOpen, err := net.ParseCIDR("0.0.0.0/0")
	if err != nil {
		t.Fatalf("parsing CIDR: %v", err)
	}

	foreign := hcloud.FirewallRule{
		Direction: hcloud.FirewallRuleDirectionIn,
		Protocol:  hcloud.FirewallRuleProtocolTCP,
		Port:      &httpsPort,
		SourceIPs: []net.IPNet{*wideOpen},
	}

	fw := &hcloud.Firewall{Rules: append([]hcloud.FirewallRule{foreign}, sshRules([]string{"198.51.100.0/24"})...)}

	// The operator's 0.0.0.0/0 on port 443 must not appear as an SSH source.
	if got := currentSSHCIDRs(fw); len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Errorf("currentSSHCIDRs = %v, want only the SSH rule's range", got)
	}

	merged := mergeSSHRules(fw, []string{"203.0.113.7/32"})

	var sawForeign, sawSSH bool

	for _, r := range merged {
		if r.Port != nil && *r.Port == "443" {
			sawForeign = true
		}

		if isCodeboxSSHRule(r) {
			sawSSH = true

			if len(r.SourceIPs) != 1 || r.SourceIPs[0].String() != "203.0.113.7/32" {
				t.Errorf("SSH rule sources = %v, want the new range", r.SourceIPs)
			}
		}
	}

	if !sawForeign {
		t.Error("the operator's port-443 rule was deleted")
	}

	if !sawSSH {
		t.Error("the codebox SSH rule is missing from the merged set")
	}
}

func TestMergeSSHRules_RevokeToEmptyKeepsForeignRules(t *testing.T) {
	t.Parallel()

	httpsPort := "443"

	_, anyNet, err := net.ParseCIDR("0.0.0.0/0")
	if err != nil {
		t.Fatalf("parsing CIDR: %v", err)
	}

	fw := &hcloud.Firewall{Rules: append(
		[]hcloud.FirewallRule{{
			Direction: hcloud.FirewallRuleDirectionIn,
			Protocol:  hcloud.FirewallRuleProtocolTCP,
			Port:      &httpsPort,
			SourceIPs: []net.IPNet{*anyNet},
		}},
		sshRules([]string{"203.0.113.7/32"})...,
	)}

	merged := mergeSSHRules(fw, nil)

	if len(merged) != 1 {
		t.Fatalf("revoke-to-empty produced %d rules, want only the foreign one", len(merged))
	}

	if merged[0].Port == nil || *merged[0].Port != "443" {
		t.Errorf("the surviving rule is not the operator's: %+v", merged[0])
	}
}

// TestMergeSSHRules_EmptyResultIsNotNil guards the wire format: hcloud-go
// sends a nil slice as "rules": null, which the API rejects.
func TestMergeSSHRules_EmptyResultIsNotNil(t *testing.T) {
	t.Parallel()

	for name, fw := range map[string]*hcloud.Firewall{
		"no firewall":       nil,
		"empty firewall":    {},
		"only the SSH rule": {Rules: sshRules([]string{"203.0.113.7/32"})},
	} {
		if got := mergeSSHRules(fw, nil); got == nil {
			t.Errorf("%s: mergeSSHRules returned nil, want an empty slice", name)
		}
	}
}

// TestIsCodeboxSSHRule_IgnoresOtherShapes guards the identity used for merging.
func TestIsCodeboxSSHRule_IgnoresOtherShapes(t *testing.T) {
	t.Parallel()

	sshPort := "2222"
	otherPort := "443"

	tests := []struct {
		name string
		rule hcloud.FirewallRule
		want bool
	}{
		{
			name: "inbound tcp 2222 is ours",
			rule: hcloud.FirewallRule{Direction: hcloud.FirewallRuleDirectionIn, Protocol: hcloud.FirewallRuleProtocolTCP, Port: &sshPort},
			want: true,
		},
		{
			name: "different port is not ours",
			rule: hcloud.FirewallRule{Direction: hcloud.FirewallRuleDirectionIn, Protocol: hcloud.FirewallRuleProtocolTCP, Port: &otherPort},
		},
		{
			name: "outbound is not ours",
			rule: hcloud.FirewallRule{Direction: hcloud.FirewallRuleDirectionOut, Protocol: hcloud.FirewallRuleProtocolTCP, Port: &sshPort},
		},
		{
			name: "udp is not ours",
			rule: hcloud.FirewallRule{Direction: hcloud.FirewallRuleDirectionIn, Protocol: hcloud.FirewallRuleProtocolUDP, Port: &sshPort},
		},
		{
			name: "icmp with no port is not ours",
			rule: hcloud.FirewallRule{Direction: hcloud.FirewallRuleDirectionIn, Protocol: hcloud.FirewallRuleProtocolICMP},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := isCodeboxSSHRule(tt.rule); got != tt.want {
				t.Errorf("isCodeboxSSHRule() = %v, want %v", got, tt.want)
			}
		})
	}
}
