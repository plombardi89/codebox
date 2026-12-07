package hetzner

import (
	"net"
	"reflect"
	"slices"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
)

// TestSSHRules covers the central security property: a Hetzner firewall with
// no inbound rules denies all inbound traffic, so no allowed ranges -- or only
// invalid ones, which must never degrade into an allow-all rule -- means no
// rules at all.
func TestSSHRules(t *testing.T) {
	t.Parallel()

	for _, allowed := range [][]string{nil, {}, {"not-a-cidr", ""}} {
		if rules := sshRules(allowed); len(rules) != 0 {
			t.Errorf("sshRules(%q) produced %d rules, want none (deny all)", allowed, len(rules))
		}
	}

	rules := sshRules([]string{"203.0.113.0/24"})
	if len(rules) != 1 {
		t.Fatalf("got %d rules, want 1", len(rules))
	}

	r := rules[0]

	if r.Direction != hcloud.FirewallRuleDirectionIn || r.Protocol != hcloud.FirewallRuleProtocolTCP {
		t.Errorf("rule is %s %s, want inbound tcp", r.Direction, r.Protocol)
	}

	if r.Port == nil || *r.Port != "2222" {
		t.Errorf("Port = %v, want 2222", r.Port)
	}

	if len(r.SourceIPs) != 1 || r.SourceIPs[0].String() != "203.0.113.0/24" {
		t.Errorf("SourceIPs = %v, want only 203.0.113.0/24", r.SourceIPs)
	}

	if !isCodeboxSSHRule(r) {
		t.Errorf("Description = %v, want the one marking codebox's rule", r.Description)
	}
}

// TestMergeSSHRules_PreservesForeignRules checks that only the rule carrying
// codebox's description is codebox's. An operator's rules -- including one
// for inbound TCP to the SSH port, the shape of codebox's own -- must neither
// be deleted nor have their sources read as SSH allowances, even when the
// last allowance is revoked.
func TestMergeSSHRules_PreservesForeignRules(t *testing.T) {
	t.Parallel()

	_, wideOpen, err := net.ParseCIDR("0.0.0.0/0")
	if err != nil {
		t.Fatalf("parsing CIDR: %v", err)
	}

	in, tcp := hcloud.FirewallRuleDirectionIn, hcloud.FirewallRuleProtocolTCP
	anywhere := []net.IPNet{*wideOpen}

	foreign := []hcloud.FirewallRule{
		{Direction: in, Protocol: tcp, Port: hcloud.Ptr("443"), SourceIPs: anywhere},
		{Direction: hcloud.FirewallRuleDirectionOut, Protocol: tcp, Port: hcloud.Ptr("2222"), DestinationIPs: anywhere},
		{Direction: in, Protocol: hcloud.FirewallRuleProtocolUDP, Port: hcloud.Ptr("2222"), SourceIPs: anywhere},
		{Direction: in, Protocol: hcloud.FirewallRuleProtocolICMP, SourceIPs: anywhere},
		{Direction: in, Protocol: tcp, Port: hcloud.Ptr("2222"), SourceIPs: anywhere},
		{Direction: in, Protocol: tcp, Port: hcloud.Ptr("2222"), SourceIPs: anywhere, Description: hcloud.Ptr("bastion")},
	}

	fw := &hcloud.Firewall{Rules: append(slices.Clone(foreign), sshRules([]string{"198.51.100.0/24"})...)}

	if got := currentSSHCIDRs(fw); len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Errorf("currentSSHCIDRs = %v, want only the SSH rule's range", got)
	}

	merged := mergeSSHRules(fw, []string{"203.0.113.7/32"})

	if len(merged) != len(foreign)+1 || !reflect.DeepEqual(merged[:len(foreign)], foreign) {
		t.Fatalf("merged = %+v, want the foreign rules followed by the SSH rule", merged)
	}

	if ssh := merged[len(foreign)]; len(ssh.SourceIPs) != 1 || ssh.SourceIPs[0].String() != "203.0.113.7/32" {
		t.Errorf("SSH rule sources = %v, want the new range", ssh.SourceIPs)
	}

	if merged := mergeSSHRules(fw, nil); !reflect.DeepEqual(merged, foreign) {
		t.Errorf("revoking every allowance left %+v, want only the foreign rules", merged)
	}
}
