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

// firewallName returns the Hetzner firewall name for a box.
func firewallName(boxName string) string {
	return boxname.HostPrefix + boxName
}

// sshRuleDescription is applied to every SSH rule codebox creates so that
// rules it owns can be told apart from any added out of band.
const sshRuleDescription = "codebox ssh"

// ensureFirewall creates or updates the box's firewall so that inbound SSH is
// permitted only from allowed.
//
// Without a cloud firewall every port on the public IPv4 and IPv6 address is
// reachable, and the only protection is in-guest firewalld, which cloud-init
// configures late in boot.
func (h *hetznerProvider) ensureFirewall(
	ctx context.Context, client *hcloud.Client, st *state.Box, allowed []string,
) (*hcloud.Firewall, error) {
	name := firewallName(st.Name)

	fw, _, err := client.Firewall.GetByName(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("looking up firewall %s: %w", name, err)
	}

	rules := mergeSSHRules(fw, allowed)

	if fw == nil {
		h.log.Info("creating firewall", "name", name, "allowed", allowed)

		result, _, err := client.Firewall.Create(ctx, hcloud.FirewallCreateOpts{
			Name:  name,
			Rules: rules,
			Labels: map[string]string{
				"codebox":     "true",
				"codebox-box": st.Name,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("creating firewall %s: %w", name, err)
		}

		if err := waitForActions(ctx, client, result.Actions); err != nil {
			return nil, err
		}

		return result.Firewall, nil
	}

	h.log.Debug("updating firewall rules", "name", name, "allowed", allowed)

	actions, _, err := client.Firewall.SetRules(ctx, fw, hcloud.FirewallSetRulesOpts{Rules: rules})
	if err != nil {
		return nil, fmt.Errorf("setting firewall rules on %s: %w", name, err)
	}

	if err := waitForActions(ctx, client, actions); err != nil {
		return nil, err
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
	raw, ok := st.ProviderData[KeyServerID]
	if !ok {
		return fmt.Errorf("box %q has no server recorded in its local state", st.Name)
	}

	serverID, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("parsing server_id %q: %w", raw, err)
	}

	for _, applied := range fw.AppliedTo {
		if applied.Server != nil && applied.Server.ID == serverID {
			return nil
		}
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

	return waitForActions(ctx, client, actions)
}

// deleteFirewall removes the box's firewall and clears its recorded ID.
//
// Without this, every deleted box left an orphaned firewall counting against
// the project quota, and firewall_id lingered in state pointing at it. The ID
// is cleared only once the firewall is actually gone, so a failed cleanup can
// be retried.
func (h *hetznerProvider) deleteFirewall(ctx context.Context, client *hcloud.Client, st *state.Box) error {
	fw, _, err := client.Firewall.GetByName(ctx, firewallName(st.Name))
	if err != nil {
		return fmt.Errorf("looking up firewall for deletion: %w", err)
	}

	if fw == nil {
		delete(st.ProviderData, KeyFirewallID)
		return nil
	}

	// A firewall still applied to resources cannot be deleted, so detach
	// first. The server is already gone by this point, but the association
	// may not have been cleaned up yet.
	resources := make([]hcloud.FirewallResource, 0, len(fw.AppliedTo))

	for _, applied := range fw.AppliedTo {
		if applied.Server == nil {
			continue
		}

		resources = append(resources, hcloud.FirewallResource{
			Type:   hcloud.FirewallResourceTypeServer,
			Server: &hcloud.FirewallResourceServer{ID: applied.Server.ID},
		})
	}

	if len(resources) > 0 {
		actions, _, err := client.Firewall.RemoveResources(ctx, fw, resources)
		if err != nil {
			return fmt.Errorf("detaching firewall %s before deletion: %w", fw.Name, err)
		}

		if err := waitForActions(ctx, client, actions); err != nil {
			return err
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
	if len(allowed) == 0 {
		return nil
	}

	sources := make([]net.IPNet, 0, len(allowed))

	for _, cidr := range allowed {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil || ipnet == nil {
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

// waitForActions waits for a batch of Hetzner actions to complete.
func waitForActions(ctx context.Context, client *hcloud.Client, actions []*hcloud.Action) error {
	for _, a := range actions {
		if a == nil {
			continue
		}

		if err := client.Action.WaitFor(ctx, a); err != nil {
			return fmt.Errorf("waiting for firewall action: %w", err)
		}
	}

	return nil
}

// isCodeboxSSHRule reports whether a rule is the inbound SSH rule codebox
// manages.
//
// Matching is on the rule's shape -- inbound TCP to the codebox SSH port --
// rather than on its description, which an operator can edit. Any other rule
// in the firewall belongs to someone else and must be left alone.
func isCodeboxSSHRule(rule hcloud.FirewallRule) bool {
	if rule.Direction != hcloud.FirewallRuleDirectionIn {
		return false
	}

	if rule.Protocol != hcloud.FirewallRuleProtocolTCP {
		return false
	}

	return rule.Port != nil && *rule.Port == strconv.Itoa(provider.SSHPort)
}

// currentSSHCIDRs returns the source ranges currently permitted to reach SSH.
//
// Only the codebox SSH rule is read. Harvesting sources from every inbound
// rule meant an operator's rule on another port contributed its ranges to the
// SSH allow list, and the rebuild below then reincarnated them as SSH
// allowances while deleting the original rule.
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
// which the API rejects; an empty list is how all rules are removed. A nil
// result made every update that left the firewall empty fail -- including
// revoking the last allowance, so a --ttl grant could not close itself.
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
func (h *hetznerProvider) AllowSSH(ctx context.Context, req provider.Request, rule provider.FirewallRule) error {
	cidr, err := provider.NormaliseCIDR(rule.CIDR)
	if err != nil {
		return err
	}

	client, err := h.client()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	fw, _, err := client.Firewall.GetByName(ctx, firewallName(req.Box.Name))
	if err != nil {
		return fmt.Errorf("looking up firewall: %w", err)
	}

	allowed := currentSSHCIDRs(fw)
	for _, existing := range allowed {
		if existing == cidr {
			h.log.Info("SSH is already permitted from this range", "cidr", cidr)
			return nil
		}
	}

	fw, err = h.ensureFirewall(ctx, client, req.Box, append(allowed, cidr))
	if err != nil {
		return err
	}

	return h.attachFirewall(ctx, client, req.Box, fw)
}

// RevokeSSH implements provider.Firewaller.
func (h *hetznerProvider) RevokeSSH(ctx context.Context, req provider.Request, cidr string) error {
	target, err := provider.NormaliseCIDR(cidr)
	if err != nil {
		return err
	}

	client, err := h.client()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	fw, _, err := client.Firewall.GetByName(ctx, firewallName(req.Box.Name))
	if err != nil {
		return fmt.Errorf("looking up firewall: %w", err)
	}

	remaining := make([]string, 0)

	for _, existing := range currentSSHCIDRs(fw) {
		if existing != target {
			remaining = append(remaining, existing)
		}
	}

	fw, err = h.ensureFirewall(ctx, client, req.Box, remaining)
	if err != nil {
		return err
	}

	return h.attachFirewall(ctx, client, req.Box, fw)
}

// ListSSHRules implements provider.Firewaller.
func (h *hetznerProvider) ListSSHRules(ctx context.Context, req provider.Request) ([]provider.FirewallRule, error) {
	client, err := h.client()
	if err != nil {
		return nil, fmt.Errorf("creating hcloud client: %w", err)
	}

	fw, _, err := client.Firewall.GetByName(ctx, firewallName(req.Box.Name))
	if err != nil {
		return nil, fmt.Errorf("looking up firewall: %w", err)
	}

	var out []provider.FirewallRule

	for _, cidr := range currentSSHCIDRs(fw) {
		out = append(out, provider.FirewallRule{CIDR: cidr, Description: sshRuleDescription})
	}

	return out, nil
}
