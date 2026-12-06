package provider

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/plombardi89/codebox/internal/state"
)

// SSHPort is the port codebox runs sshd on inside every VM.
const SSHPort = state.DefaultSSHPort

// AllowAnyCIDR opens a rule to the entire internet. It exists so that
// deliberately doing so is greppable and reads as alarming at the call site.
const AllowAnyCIDR = "0.0.0.0/0"

// CoversEverything reports whether a CIDR spans an entire address family,
// such as 0.0.0.0/0 or ::/0.
//
// Matching only the literal AllowAnyCIDR would let '::/0' open a box to every
// IPv6 address -- and Hetzner gives every server a public IPv6 address --
// without the confirmation that guards 0.0.0.0/0.
func CoversEverything(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)

	return err == nil && p.Bits() == 0
}

// ErrNoFirewall is returned by Firewaller.ListSSHRules when no cloud firewall
// protects the box. That is not the same as a firewall with no SSH
// allowances: without a firewall, every port on the public address is open.
var ErrNoFirewall = errors.New("no cloud firewall is attached to the box")

// Firewaller is implemented by providers whose SSH exposure can be adjusted
// after a box is created.
//
// Codeboxes are reachable over Tailscale, so the cloud firewall denies inbound
// SSH by default. These methods exist as a break-glass path for when the
// tailnet is unavailable and the box must be reached over its public address.
type Firewaller interface {
	// AllowSSH permits inbound SSH from a CIDR. added is false when the range
	// was already permitted, so a caller that grants access temporarily knows
	// not to revoke an allowance it did not create.
	AllowSSH(ctx context.Context, req Request, cidr string) (added bool, err error)

	// RevokeSSH removes an allowance. removed is false when the range was not
	// permitted, which is not an error.
	RevokeSSH(ctx context.Context, req Request, cidr string) (removed bool, err error)

	// RevokeAllSSH removes every public SSH allowance, whatever form its
	// sources take, and returns what was removed.
	RevokeAllSSH(ctx context.Context, req Request) (removed []string, err error)

	// ListSSHRules returns the source ranges currently permitted to reach SSH,
	// or ErrNoFirewall if no firewall protects the box.
	ListSSHRules(ctx context.Context, req Request) ([]string, error)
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
