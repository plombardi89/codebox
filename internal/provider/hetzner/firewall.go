package hetzner

import (
	"context"
	"fmt"
	"net"
	"slices"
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

// boxFirewall returns the firewall recorded for the box, or nil when none is
// recorded or the recorded one no longer exists.
//
// Only the recorded ID is trusted. Looking the firewall up by name would find
// another machine's firewall for a box of the same name, and the operations
// built on this -- changing rules, deleting -- must never touch that.
func (h *hetznerProvider) boxFirewall(
	ctx context.Context, client *hcloud.Client, st *state.Box, key string,
) (*hcloud.Firewall, error) {
	id, err := recordedID(st, KeyFirewallID)
	if err != nil || id == 0 {
		return nil, err
	}

	fw, _, err := client.Firewall.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("looking up firewall %d: %w", id, err)
	}

	if fw == nil {
		return nil, nil
	}

	if !ownedByID(fw.Labels, st.Name, key) {
		return nil, fmt.Errorf("firewall %d recorded for box %q is labelled for a different box; refusing to use it", id, st.Name)
	}

	return fw, nil
}

// findFirewall locates the box's firewall on the create path: through its
// recorded ID, or failing that by name -- which covers an interrupted create
// that made the firewall but never saved its ID. A firewall found by name is
// adopted only if its labels show it was made for this box's key pair.
func (h *hetznerProvider) findFirewall(
	ctx context.Context, client *hcloud.Client, st *state.Box, key string,
) (*hcloud.Firewall, error) {
	fw, err := h.boxFirewall(ctx, client, st, key)
	if err != nil || fw != nil {
		return fw, err
	}

	name := boxname.HostPrefix + st.Name

	fw, _, err = client.Firewall.GetByName(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("looking up firewall %s: %w", name, err)
	}

	if fw != nil && !provider.OwnedBy(fw.Labels, st.Name, key) {
		return nil, fmt.Errorf(
			"a firewall named %q already exists in this Hetzner project but was not created for this box; "+
				"it may belong to another machine's box of the same name. Delete it in the Hetzner console "+
				"if it is unused, or choose a different box name", name)
	}

	return fw, nil
}

// ensureFirewall creates fw if it is nil, or updates its rules, so that
// inbound SSH is permitted only from allowed. Rules codebox does not own are
// preserved.
func (h *hetznerProvider) ensureFirewall(
	ctx context.Context, client *hcloud.Client, st *state.Box, fw *hcloud.Firewall, allowed []string, key string,
) (*hcloud.Firewall, error) {
	if fw != nil && appliedToOtherServer(fw, recordedServerID(st)) {
		return nil, fmt.Errorf(
			"firewall %s is attached to a server that does not belong to box %q; refusing to change its rules",
			fw.Name, st.Name)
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

// attachFirewall applies a firewall to the box's server if it is not already
// applied.
//
// A firewall only takes effect once attached. On the create path attachment
// happens through ServerCreateOpts, but if the firewall was detached out of
// band, rule changes alone would have no effect and 'firewall allow' would
// report success while changing nothing.
func (h *hetznerProvider) attachFirewall(
	ctx context.Context, client *hcloud.Client, st *state.Box, fw *hcloud.Firewall,
) error {
	serverID := recordedServerID(st)
	if serverID == 0 {
		return fmt.Errorf("box %q has no server recorded in its local state", st.Name)
	}

	if appliedTo(fw, serverID) {
		return nil
	}

	h.log.Warn("re-attaching the box's firewall, which had been detached; "+
		"inbound traffic it does not permit will be denied", "name", fw.Name, "server_id", serverID)

	actions, _, err := client.Firewall.ApplyResources(ctx, fw, []hcloud.FirewallResource{{
		Type:   hcloud.FirewallResourceTypeServer,
		Server: &hcloud.FirewallResourceServer{ID: serverID},
	}})
	if err != nil {
		return fmt.Errorf("attaching firewall %s to server %d: %w", fw.Name, serverID, err)
	}

	if err := client.Action.WaitFor(ctx, actions...); err != nil {
		return fmt.Errorf("waiting for firewall %s to be attached: %w", fw.Name, err)
	}

	return nil
}

// deleteFirewall removes the box's firewall and clears its recorded ID.
//
// serverID is the box's server, which has just been deleted; a stale
// attachment to it is removed first, since an attached firewall cannot be
// deleted. An attachment to any other server means the firewall is not this
// box's alone, and it is left in place.
//
// The ID is cleared only once the firewall is actually gone, so a failed
// cleanup can be retried.
func (h *hetznerProvider) deleteFirewall(
	ctx context.Context, client *hcloud.Client, st *state.Box, serverID int64, key string,
) error {
	fw, err := h.boxFirewall(ctx, client, st, key)
	if err != nil {
		return err
	}

	if fw == nil {
		delete(st.ProviderData, KeyFirewallID)
		return nil
	}

	if appliedToOtherServer(fw, serverID) {
		return fmt.Errorf("firewall %s is attached to a server that does not belong to box %q; not deleting it",
			fw.Name, st.Name)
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
// The result is never nil. hcloud-go serialises a nil slice as "rules": null,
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

// AllowSSH implements provider.Firewaller.
func (h *hetznerProvider) AllowSSH(ctx context.Context, req provider.Request, cidr string) (bool, error) {
	cidr, err := provider.NormaliseCIDR(cidr)
	if err != nil {
		return false, err
	}

	key, err := provider.RequireKeyID(req)
	if err != nil {
		return false, err
	}

	client, err := h.newClient()
	if err != nil {
		return false, fmt.Errorf("creating hcloud client: %w", err)
	}

	fw, err := h.boxFirewall(ctx, client, req.Box, key)
	if err != nil {
		return false, err
	}

	allowed := currentSSHCIDRs(fw)

	added := !slices.Contains(allowed, cidr)
	if added {
		// Labelled with the box's key, so that 'up --recreate' can
		// recognise a firewall created here as the box's own by name.
		fw, err = h.ensureFirewall(ctx, client, req.Box, fw, append(allowed, cidr), key)
		if err != nil {
			return false, err
		}
	}

	// A range already allowed is attached too: an allowance in a firewall
	// that protects nothing restricts nothing, and 'firewall ls' tells the
	// user this command attaches one.
	return added, h.attachFirewall(ctx, client, req.Box, fw)
}

// RevokeSSH implements provider.Firewaller.
func (h *hetznerProvider) RevokeSSH(ctx context.Context, req provider.Request, cidr string) (bool, error) {
	target, err := provider.NormaliseCIDR(cidr)
	if err != nil {
		return false, err
	}

	return h.revoke(ctx, req, func(existing string) bool { return existing == target })
}

// RevokeAllSSH implements provider.Firewaller.
func (h *hetznerProvider) RevokeAllSSH(ctx context.Context, req provider.Request) ([]string, error) {
	var removed []string

	_, err := h.revoke(ctx, req, func(existing string) bool {
		removed = append(removed, existing)

		return true
	})
	if err != nil {
		return nil, err
	}

	return removed, nil
}

// revoke removes the SSH allowances matched by drop, reporting whether any
// were removed.
func (h *hetznerProvider) revoke(ctx context.Context, req provider.Request, drop func(string) bool) (bool, error) {
	key, err := provider.RequireKeyID(req)
	if err != nil {
		return false, err
	}

	client, err := h.newClient()
	if err != nil {
		return false, fmt.Errorf("creating hcloud client: %w", err)
	}

	fw, err := h.boxFirewall(ctx, client, req.Box, key)
	if err != nil {
		return false, err
	}

	// Without a firewall there is nothing to revoke, and creating one here
	// would start denying traffic the caller did not ask to change.
	if fw == nil {
		return false, nil
	}

	current := currentSSHCIDRs(fw)
	remaining := make([]string, 0, len(current))

	for _, existing := range current {
		if !drop(existing) {
			remaining = append(remaining, existing)
		}
	}

	if len(remaining) == len(current) {
		return false, nil
	}

	fw, err = h.ensureFirewall(ctx, client, req.Box, fw, remaining, key)
	if err != nil {
		return false, err
	}

	if err := h.attachFirewall(ctx, client, req.Box, fw); err != nil {
		return false, err
	}

	return true, nil
}

// ListSSHRules implements provider.Firewaller.
func (h *hetznerProvider) ListSSHRules(ctx context.Context, req provider.Request) ([]string, error) {
	key, err := provider.RequireKeyID(req)
	if err != nil {
		return nil, err
	}

	client, err := h.newClient()
	if err != nil {
		return nil, fmt.Errorf("creating hcloud client: %w", err)
	}

	fw, err := h.boxFirewall(ctx, client, req.Box, key)
	if err != nil {
		return nil, err
	}

	// An absent or detached firewall is not "no allowances": the CLI would
	// render that as "reachable over Tailscale only" for a box whose every
	// port is open.
	if fw == nil {
		return nil, provider.ErrNoFirewall
	}

	if serverID := recordedServerID(req.Box); serverID != 0 && !appliedTo(fw, serverID) {
		return nil, fmt.Errorf("firewall %s is not attached to the box's server: %w", fw.Name, provider.ErrNoFirewall)
	}

	return currentSSHCIDRs(fw), nil
}

// appliedTo reports whether a firewall is attached to the given server.
func appliedTo(fw *hcloud.Firewall, serverID int64) bool {
	for _, applied := range fw.AppliedTo {
		if applied.Server != nil && applied.Server.ID == serverID {
			return true
		}
	}

	return false
}
