package hetzner

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// KeyFirewallID records the firewall attached to a box.
const KeyFirewallID = "firewall_id"

// sshRuleDescription is applied to every SSH rule codebox creates so that
// rules it owns can be told apart from any added out of band. Existing boxes'
// rules carry it, so changing it would hand them to the operator.
const sshRuleDescription = "codebox ssh"

// recordedID returns the resource ID recorded under key, or 0 if none is.
func recordedID(st *state.Box, key string) (int64, error) {
	raw := st.ProviderData[key]
	if raw == "" {
		return 0, nil
	}

	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parsing %s %q: %w", key, raw, err)
	}

	return id, nil
}

// recordedServerID returns the box's server ID, or 0 if none is recorded or
// the recorded one is unreadable.
func recordedServerID(st *state.Box) int64 {
	id, err := recordedID(st, KeyServerID)
	if err != nil {
		return 0
	}

	return id
}

// ensureFirewall creates fw if it is nil, or updates its rules, so that
// inbound SSH is permitted only from allowed. Rules codebox does not own are
// preserved. A firewall it creates is recorded in req's box, and saved
// through req's checkpoint.
func (h *hetznerProvider) ensureFirewall(
	ctx context.Context, client *hcloud.Client, req provider.Request, fw *hcloud.Firewall, allowed []string,
) (*hcloud.Firewall, error) {
	st, key := req.Box, req.KeyID

	if err := provider.CheckUnshared(firewallState(fw, recordedServerID(st)), st.Name); err != nil {
		return nil, err
	}

	rules := mergeSSHRules(fw, allowed)

	if fw == nil {
		name := boxname.HostPrefix + st.Name
		h.log.Info("creating firewall", "name", name, "allowed", allowed)

		result, _, err := client.Firewall.Create(ctx, hcloud.FirewallCreateOpts{
			Name:   name,
			Rules:  rules,
			Labels: provider.OwnerLabels(st.Name, key),
		})
		if err != nil {
			return nil, fmt.Errorf("creating firewall %s: %w", name, err)
		}

		// Record the firewall the moment it exists. If the wait below fails,
		// an unrecorded firewall could not be found by the box's own later
		// commands, would block re-creating one under its name, and would
		// never be deleted.
		st.EnsureProviderData()
		st.ProviderData[KeyFirewallID] = strconv.FormatInt(result.Firewall.ID, 10)

		if err := req.SaveCheckpoint(); err != nil {
			return nil, err
		}

		if err := client.Action.WaitFor(ctx, result.Actions...); err != nil {
			return nil, fmt.Errorf("waiting for firewall %s to be created: %w", name, err)
		}

		return result.Firewall, nil
	}

	h.log.Debug("updating firewall rules", "name", fw.Name, "allowed", allowed)

	actions, _, err := client.Firewall.SetRules(ctx, fw, hcloud.FirewallSetRulesOpts{Rules: rules})
	if err != nil {
		return nil, fmt.Errorf("setting firewall rules on %s: %w", fw.Name, err)
	}

	if err := client.Action.WaitFor(ctx, actions...); err != nil {
		return nil, fmt.Errorf("waiting for the rules of firewall %s: %w", fw.Name, err)
	}

	return fw, nil
}

// deleteFirewall removes the box's firewall, if it has one, and clears its
// recorded ID.
//
// serverID is the box's server, which has just been deleted; a stale
// attachment to it is removed first, since an attached firewall cannot be
// deleted. An attachment to anything else means the firewall is not this
// box's alone, and it is left in place.
//
// The ID is cleared only once the firewall is actually gone, so a failed
// cleanup can be retried.
func (h *hetznerProvider) deleteFirewall(
	ctx context.Context, client *hcloud.Client, st *state.Box, fw *hcloud.Firewall, serverID int64,
) error {
	if fw == nil {
		delete(st.ProviderData, KeyFirewallID)
		return nil
	}

	// Read again: deleting the server detached the firewall from it.
	fw, _, err := client.Firewall.GetByID(ctx, fw.ID)
	if err != nil {
		return fmt.Errorf("looking up firewall %s: %w", fw.Name, err)
	}

	if fw == nil {
		delete(st.ProviderData, KeyFirewallID)
		return nil
	}

	if attachment(fw, serverID) == provider.FirewallShared {
		return fmt.Errorf("firewall %s is attached to something other than box %q; not deleting it: %w",
			fw.Name, st.Name, provider.ErrSharedFirewall)
	}

	if serverID != 0 && len(fw.AppliedTo) > 0 {
		actions, _, err := client.Firewall.RemoveResources(ctx, fw, []hcloud.FirewallResource{{
			Type:   hcloud.FirewallResourceTypeServer,
			Server: &hcloud.FirewallResourceServer{ID: serverID},
		}})
		if err != nil {
			return fmt.Errorf("detaching firewall %s before deletion: %w", fw.Name, err)
		}

		if err := client.Action.WaitFor(ctx, actions...); err != nil {
			return fmt.Errorf("waiting for firewall %s to be detached: %w", fw.Name, err)
		}
	}

	h.log.Info("deleting firewall", "name", fw.Name)

	if _, err := client.Firewall.Delete(ctx, fw); err != nil {
		return fmt.Errorf("deleting firewall %s: %w", fw.Name, err)
	}

	delete(st.ProviderData, KeyFirewallID)

	return nil
}

// sshRules builds the inbound rule set for the given source ranges.
//
// An empty slice yields no rules at all. A Hetzner firewall with no inbound
// rules denies all inbound traffic, which is the intended default: boxes are
// reached over Tailscale.
func sshRules(allowed []string) []hcloud.FirewallRule {
	sources := make([]net.IPNet, 0, len(allowed))

	for _, cidr := range allowed {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}

		sources = append(sources, *ipnet)
	}

	if len(sources) == 0 {
		return nil
	}

	port := strconv.Itoa(provider.SSHPort)

	return []hcloud.FirewallRule{{
		Direction:   hcloud.FirewallRuleDirectionIn,
		Protocol:    hcloud.FirewallRuleProtocolTCP,
		Port:        &port,
		SourceIPs:   sources,
		Description: hcloud.Ptr(sshRuleDescription),
	}}
}

// isCodeboxSSHRule reports whether a rule is the inbound SSH rule codebox
// manages, which is the one carrying its description.
//
// The rule's shape -- inbound TCP to the codebox SSH port -- would not do: an
// operator may add a rule of that shape for their own reasons, and a rebuild
// or a revoke must not replace or remove it. A rule whose description an
// operator changes becomes theirs in turn.
func isCodeboxSSHRule(rule hcloud.FirewallRule) bool {
	return rule.Description != nil && *rule.Description == sshRuleDescription
}

// currentSSHCIDRs returns the source ranges currently permitted to reach SSH.
//
// Only the codebox SSH rule is read: an operator's rule, even one for the SSH
// port, must not contribute its ranges to the SSH allow list, where a rule
// rebuild would turn them into codebox's allowances.
func currentSSHCIDRs(fw *hcloud.Firewall) []string {
	if fw == nil {
		return nil
	}

	var out []string

	for _, rule := range fw.Rules {
		if !isCodeboxSSHRule(rule) {
			continue
		}

		for _, src := range rule.SourceIPs {
			out = append(out, src.String())
		}
	}

	return out
}

// mergeSSHRules returns the firewall's rules with only the codebox SSH rule
// replaced, preserving every rule codebox does not own.
//
// The result is never nil. hcloud-go serializes a nil slice as "rules": null,
// which the API rejects; an empty list is how all rules are removed, as when
// a --ttl grant revokes the last allowance.
func mergeSSHRules(fw *hcloud.Firewall, allowed []string) []hcloud.FirewallRule {
	merged := make([]hcloud.FirewallRule, 0)

	if fw != nil {
		for _, rule := range fw.Rules {
			if isCodeboxSSHRule(rule) {
				continue
			}

			merged = append(merged, rule)
		}
	}

	return append(merged, sshRules(allowed)...)
}

// A Hetzner server has a public address, so the box has a cloud firewall.
var (
	_ provider.FirewallStore = (*hetznerProvider)(nil)
	_ provider.TailscaleSSH  = (*hetznerProvider)(nil)
)

// OpenFirewall implements provider.FirewallStore.
func (h *hetznerProvider) OpenFirewall(ctx context.Context, req provider.Request) (provider.BoxFirewall, error) {
	client, err := h.newClient()
	if err != nil {
		return nil, fmt.Errorf("creating hcloud client: %w", err)
	}

	res, err := h.resolve(ctx, client, req)
	if err != nil {
		return nil, err
	}

	if res.server == nil {
		return nil, fmt.Errorf("box %q has no server for a firewall to protect: %w",
			req.Box.Name, provider.ErrNeedsCreate)
	}

	return &boxFirewall{h: h, client: client, req: req, server: res.server, fw: res.firewall}, nil
}

// boxFirewall is the box's firewall, as OpenFirewall read it.
type boxFirewall struct {
	h      *hetznerProvider
	client *hcloud.Client
	req    provider.Request
	server *hcloud.Server

	// fw is the box's firewall, nil if it has none.
	fw *hcloud.Firewall
}

// State implements provider.BoxFirewall.
func (b *boxFirewall) State() provider.FirewallState {
	return firewallState(b.fw, b.server.ID)
}

// firewallState is fw, the box's firewall or nil if it has none, as seen by
// the box whose server is serverID, which is 0 for a box without one.
//
// A Hetzner server with no firewall attached accepts inbound traffic on
// every port.
func firewallState(fw *hcloud.Firewall, serverID int64) provider.FirewallState {
	if fw == nil {
		return provider.FirewallState{Name: "no firewall", OpenWhenUnprotected: true}
	}

	return provider.FirewallState{
		Name:                fmt.Sprintf("firewall %s (%d)", fw.Name, fw.ID),
		Sources:             currentSSHCIDRs(fw),
		Attachment:          attachment(fw, serverID),
		OpenWhenUnprotected: true,
	}
}

// WriteSources implements provider.BoxFirewall.
func (b *boxFirewall) WriteSources(ctx context.Context, sources []string) error {
	fw, err := b.h.ensureFirewall(ctx, b.client, b.req, b.fw, sources)
	if err != nil {
		return err
	}

	b.fw = fw

	return nil
}

// Attach implements provider.BoxFirewall.
func (b *boxFirewall) Attach(ctx context.Context) error {
	if b.fw == nil {
		return fmt.Errorf("box %q has no firewall to attach", b.req.Box.Name)
	}

	h, fw, serverID := b.h, b.fw, b.server.ID

	h.log.Warn("attaching the box's firewall, which was not attached to its server; "+
		"inbound traffic it does not permit will be denied", "name", fw.Name, "server_id", serverID)

	actions, _, err := b.client.Firewall.ApplyResources(ctx, fw, []hcloud.FirewallResource{{
		Type:   hcloud.FirewallResourceTypeServer,
		Server: &hcloud.FirewallResourceServer{ID: serverID},
	}})
	if err != nil {
		return fmt.Errorf("attaching firewall %s to server %d: %w", fw.Name, serverID, err)
	}

	if err := b.client.Action.WaitFor(ctx, actions...); err != nil {
		return fmt.Errorf("waiting for firewall %s to be attached: %w", fw.Name, err)
	}

	return nil
}

// attachment tells what a firewall is attached to, for the box whose server
// is serverID, which is 0 for a box without one. Anything but that server --
// another server, or a label selector, whichever servers it matches -- is
// something else.
func attachment(fw *hcloud.Firewall, serverID int64) provider.Attachment {
	if len(fw.AppliedTo) == 0 {
		return provider.FirewallDetached
	}

	for _, applied := range fw.AppliedTo {
		if applied.Type != hcloud.FirewallResourceTypeServer || applied.Server == nil || applied.Server.ID != serverID {
			return provider.FirewallShared
		}
	}

	return provider.FirewallAttached
}
