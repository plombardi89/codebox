package provider

import (
	"context"
	"fmt"
	"net/netip"
)

// SSHPort is the port codebox runs sshd on inside every VM.
const SSHPort = 2222

// AllowAnyCIDR opens a rule to the entire internet. It exists so that
// deliberately doing so is greppable and reads as alarming at the call site.
const AllowAnyCIDR = "0.0.0.0/0"

// FirewallRule describes one inbound SSH allowance.
type FirewallRule struct {
	// CIDR is the source range permitted to reach the SSH port.
	CIDR string

	// Description records why the rule exists, so an operator can tell an
	// intentional break-glass entry from a leftover.
	Description string
}

// Firewaller is implemented by providers whose SSH exposure can be adjusted
// after a box is created.
//
// Codeboxes are reachable over Tailscale, so the cloud firewall denies inbound
// SSH by default. These methods exist as a break-glass path for when the
// tailnet is unavailable and the box must be reached over its public address.
type Firewaller interface {
	// AllowSSH permits inbound SSH from a CIDR.
	AllowSSH(ctx context.Context, req Request, rule FirewallRule) error

	// RevokeSSH removes a previously granted allowance. Revoking a CIDR that
	// is not present is not an error.
	RevokeSSH(ctx context.Context, req Request, cidr string) error

	// ListSSHRules returns the inbound SSH allowances currently in effect.
	ListSSHRules(ctx context.Context, req Request) ([]FirewallRule, error)
}

// NormaliseCIDR validates a CIDR or bare IP address and returns it in
// canonical CIDR form.
//
// A bare address is widened to a single-host prefix, so "203.0.113.7" and
// "203.0.113.7/32" are equivalent.
//
// A prefix with host bits set, such as "203.0.113.7/24", is rejected rather
// than masked. Silently turning it into 203.0.113.0/24 would grant SSH to 256
// addresses when one was intended, which is not a correction a firewall tool
// should make on the user's behalf.
func NormaliseCIDR(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("CIDR must not be empty")
	}

	if addr, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
	}

	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("%q is not a valid IP address or CIDR range: %w", s, err)
	}

	if masked := prefix.Masked(); masked != prefix {
		return "", fmt.Errorf(
			"%q has host bits set: it covers %s, which is wider than the single address %s; "+
				"pass whichever you meant explicitly",
			s, masked, prefix.Addr())
	}

	return prefix.String(), nil
}
