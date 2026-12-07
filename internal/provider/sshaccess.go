package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// Codeboxes are reachable over Tailscale, so their cloud firewall denies
// inbound SSH by default. The functions here are a break-glass path for when
// the tailnet is unavailable and a box must be reached over its public
// address: they change the sources codebox's own SSH rule admits, and nothing
// else, in the firewall codebox created for the box.
//
// They are written once, for every provider, on top of the FirewallStore each
// provider implements, so the rules they follow are the same everywhere: how
// a range is compared, what is reported as changed, which firewall may be
// changed, and when it is attached.

// FirewallStore gives the firewall operations access to a box's cloud
// firewall.
//
// It is optional. A provider whose boxes have a public address behind a cloud
// firewall implements it; one whose boxes are reachable only over the tailnet,
// with nothing public to protect, does not. codebox refuses the firewall
// commands, and creating a box with --no-tailscale, for a provider without
// one.
type FirewallStore interface {
	// OpenFirewall reads the box's firewall for one firewall operation. It
	// checks the box's resources first, as every operation does (see
	// Provider). A box without a VM has nothing for a firewall to protect,
	// and is reported with an error wrapping ErrNeedsCreate.
	OpenFirewall(ctx context.Context, req Request) (BoxFirewall, error)
}

// BoxFirewall is a box's cloud firewall, as OpenFirewall read it.
type BoxFirewall interface {
	// State returns the firewall as OpenFirewall read it.
	State() FirewallState

	// WriteSources makes codebox's SSH rule admit exactly sources, and
	// leaves every other rule as it is. A box without a firewall gets one,
	// unattached, recorded in the box's state as soon as it exists.
	WriteSources(ctx context.Context, sources []string) error

	// Attach attaches the firewall to the box's VM.
	Attach(ctx context.Context) error
}

// Attachment is what a box's firewall is attached to.
type Attachment int

const (
	// FirewallMissing: the box has no firewall.
	FirewallMissing Attachment = iota

	// FirewallDetached: the firewall is attached to nothing, so its rules
	// apply to nothing.
	FirewallDetached

	// FirewallAttached: the firewall is attached to the box's VM, and to
	// nothing else.
	FirewallAttached

	// FirewallShared: the firewall is attached to something other than the
	// box's VM -- another server or network interface, a subnet, a label
	// selector -- whether or not to the VM too, or the VM's traffic goes
	// through another firewall in its place. Changing its rules would
	// change who can reach something else, and attaching it would replace
	// that other firewall, so codebox does neither.
	FirewallShared
)

// FirewallState is a box's cloud firewall, as read for a firewall operation.
type FirewallState struct {
	// Name describes the firewall, for messages.
	Name string

	// Sources are the sources codebox's SSH rule admits, as the provider
	// holds them. They are CIDRs as codebox writes them, but an operator
	// may have written anything the provider accepts, such as "*".
	Sources []string

	// Attachment is what the firewall is attached to.
	Attachment Attachment

	// OpenWhenUnprotected reports whether the box's VM accepts all inbound
	// traffic while the firewall is not attached to it, as a Hetzner server
	// does. Otherwise it accepts none, as an Azure Standard SKU public IP
	// does unless some security group allows it.
	OpenWhenUnprotected bool
}

// ErrSharedFirewall is returned for a change to a box's firewall when the
// firewall is shared (see FirewallShared).
var ErrSharedFirewall = errors.New("the box's firewall is shared")

// CheckUnshared returns an error wrapping ErrSharedFirewall if st, the
// firewall of the box called box, is shared, and nil otherwise. codebox
// neither changes nor attaches a shared firewall: not for a firewall
// operation, and not to create the box's VM, which writes codebox's rule
// and attaches the firewall to the VM too.
func CheckUnshared(st FirewallState, box string) error {
	if st.Attachment != FirewallShared {
		return nil
	}

	return fmt.Errorf("%s is attached to something besides box %q, or the box goes through another "+
		"firewall in its place, so codebox will not change it: %w", st.Name, box, ErrSharedFirewall)
}

// openUnshared reads the box's firewall for a change to it, refusing a shared
// one.
func openUnshared(ctx context.Context, s FirewallStore, req Request) (BoxFirewall, FirewallState, error) {
	fw, err := s.OpenFirewall(ctx, req)
	if err != nil {
		return nil, FirewallState{}, err
	}

	st := fw.State()

	if err := CheckUnshared(st, req.Box.Name); err != nil {
		return nil, st, err
	}

	return fw, st, nil
}

// sameSource reports whether a source codebox's rule holds denotes the
// normalized CIDR. A source written by hand need not be in canonical form --
// "203.0.113.7" rather than "203.0.113.7/32" -- and comparing raw strings
// would make revoking it silently do nothing.
func sameSource(existing, cidr string) bool {
	if existing == cidr {
		return true
	}

	norm, err := NormalizeCIDR(existing)

	return err == nil && norm == cidr
}

// AllowSSH permits inbound SSH to the box from cidr, and makes sure the box's
// firewall is attached to it: an allowance in a firewall that protects
// nothing restricts nothing.
//
// added reports whether the rule was changed: false when the range was
// already permitted, so a caller granting access for a while knows not to
// revoke an allowance it did not make. It is true as soon as the change has
// been sent, even if it or a later step then fails, since it may have taken
// effect: such a caller can then roll back what this call did.
func AllowSSH(ctx context.Context, s FirewallStore, req Request, cidr string) (added bool, err error) {
	cidr, err = NormalizeCIDR(cidr)
	if err != nil {
		return false, err
	}

	fw, st, err := openUnshared(ctx, s, req)
	if err != nil {
		return false, err
	}

	if !slices.ContainsFunc(st.Sources, func(existing string) bool { return sameSource(existing, cidr) }) {
		added = true

		if err := fw.WriteSources(ctx, append(slices.Clone(st.Sources), cidr)); err != nil {
			return true, err
		}
	}

	if st.Attachment != FirewallAttached {
		if err := fw.Attach(ctx); err != nil {
			return added, err
		}
	}

	return added, nil
}

// RevokeSSH removes cidr from the sources codebox's rule admits. removed is
// false when the range was not permitted, which is not an error, and true as
// soon as the change has been sent, as AllowSSH's added is.
func RevokeSSH(ctx context.Context, s FirewallStore, req Request, cidr string) (removed bool, err error) {
	target, err := NormalizeCIDR(cidr)
	if err != nil {
		return false, err
	}

	gone, err := revoke(ctx, s, req, func(existing string) bool { return sameSource(existing, target) })

	return len(gone) > 0, err
}

// RevokeAllSSH removes every source codebox's rule admits, whatever form it
// takes -- including ones such as "*" or a service tag, which RevokeSSH
// cannot name because they are not CIDRs -- and returns them. It returns
// them as soon as the change has been sent, as AllowSSH's added is.
func RevokeAllSSH(ctx context.Context, s FirewallStore, req Request) (removed []string, err error) {
	return revoke(ctx, s, req, func(string) bool { return true })
}

// revoke removes the sources drop matches from codebox's rule, and returns
// them.
//
// A firewall that is not attached has its rules changed all the same, ready
// for when it is. Where a VM with no firewall attached accepts all inbound
// traffic, the firewall is attached too, whether or not anything was
// removed: the removal would otherwise not take effect, and a revoke retried
// after an earlier one removed the source but failed to attach the firewall
// finds nothing left to remove, while the VM is still open to everyone.
// Where it accepts none, the firewall is left detached, since attaching it
// would admit what its remaining rules allow.
func revoke(ctx context.Context, s FirewallStore, req Request, drop func(string) bool) ([]string, error) {
	fw, st, err := openUnshared(ctx, s, req)
	if err != nil || st.Attachment == FirewallMissing {
		return nil, err
	}

	var removed, remaining []string

	for _, existing := range st.Sources {
		if drop(existing) {
			removed = append(removed, existing)
		} else {
			remaining = append(remaining, existing)
		}
	}

	if len(removed) > 0 {
		if err := fw.WriteSources(ctx, remaining); err != nil {
			return removed, err
		}
	}

	if st.Attachment == FirewallDetached && st.OpenWhenUnprotected {
		if err := fw.Attach(ctx); err != nil {
			return removed, err
		}
	}

	return removed, nil
}

// ListSSHRules reads the box's firewall: the sources codebox's rule admits,
// and what the firewall is attached to, without which the sources say
// nothing about who can reach the box.
func ListSSHRules(ctx context.Context, s FirewallStore, req Request) (FirewallState, error) {
	fw, err := s.OpenFirewall(ctx, req)
	if err != nil {
		return FirewallState{}, err
	}

	return fw.State(), nil
}
