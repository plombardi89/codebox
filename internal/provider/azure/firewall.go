package azure

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"

	"github.com/plombardi89/codebox/internal/provider"
)

// sshRuleName is the NSG rule permitting inbound SSH.
const sshRuleName = "allow-ssh"

// sshRulePriority is the priority of the inbound SSH rule.
const sshRulePriority = 100

// sshSecurityRules builds the inbound rule set for the given source ranges.
//
// An empty slice produces no rules at all. An Azure NSG denies inbound traffic
// that no rule permits, so this is the deny-all default: boxes are reached
// over Tailscale and public SSH is a deliberate break-glass action.
func sshSecurityRules(allowed []string) []*armnetwork.SecurityRule {
	if len(allowed) == 0 {
		return nil
	}

	props := &armnetwork.SecurityRulePropertiesFormat{
		Priority:                 to.Ptr(int32(sshRulePriority)),
		Protocol:                 to.Ptr(armnetwork.SecurityRuleProtocolTCP),
		Access:                   to.Ptr(armnetwork.SecurityRuleAccessAllow),
		Direction:                to.Ptr(armnetwork.SecurityRuleDirectionInbound),
		SourcePortRange:          to.Ptr("*"),
		DestinationAddressPrefix: to.Ptr("*"),
		DestinationPortRange:     to.Ptr(fmt.Sprintf("%d", provider.SSHPort)),
	}

	// Azure accepts either a single prefix or a list, but not both.
	if len(allowed) == 1 {
		props.SourceAddressPrefix = to.Ptr(allowed[0])
	} else {
		props.SourceAddressPrefixes = to.SliceOfPtrs(allowed...)
	}

	return []*armnetwork.SecurityRule{{
		Name:       to.Ptr(sshRuleName),
		Properties: props,
	}}
}

// mergeSSHRules returns the security group's rules with only the codebox SSH
// rule replaced.
//
// BeginCreateOrUpdate replaces the entire rule collection, so sending just the
// SSH rule would delete every other rule in the group -- including any an
// operator added out of band. The rule is identified by name, which is the
// same identity currentSSHCIDRs already reads by.
func mergeSSHRules(nsg *armnetwork.SecurityGroup, allowed []string) []*armnetwork.SecurityRule {
	var merged []*armnetwork.SecurityRule

	if nsg != nil && nsg.Properties != nil {
		for _, rule := range nsg.Properties.SecurityRules {
			if rule == nil || isCodeboxSSHRule(rule) {
				continue
			}

			merged = append(merged, rule)
		}
	}

	return append(merged, sshSecurityRules(allowed)...)
}

// isCodeboxSSHRule reports whether a rule is the one codebox manages.
func isCodeboxSSHRule(rule *armnetwork.SecurityRule) bool {
	return rule != nil && rule.Name != nil && *rule.Name == sshRuleName
}

// currentSSHCIDRs returns the source ranges the SSH rule currently permits.
func currentSSHCIDRs(nsg *armnetwork.SecurityGroup) []string {
	if nsg == nil || nsg.Properties == nil {
		return nil
	}

	for _, rule := range nsg.Properties.SecurityRules {
		if !isCodeboxSSHRule(rule) || rule.Properties == nil {
			continue
		}

		if p := rule.Properties.SourceAddressPrefix; p != nil && *p != "" {
			return []string{*p}
		}

		out := make([]string, 0, len(rule.Properties.SourceAddressPrefixes))
		for _, p := range rule.Properties.SourceAddressPrefixes {
			if p != nil {
				out = append(out, *p)
			}
		}

		return out
	}

	return nil
}

// writeSSHRules writes the box's NSG with codebox's SSH rule permitting only
// allowed, keeping every other rule in existing, which is nil for a group not
// yet created.
func (a *azureProvider) writeSSHRules(
	ctx context.Context, c *clients, rg string, location *string, existing *armnetwork.SecurityGroup, allowed []string,
) (*armnetwork.SecurityGroup, error) {
	poller, err := c.nsgs.BeginCreateOrUpdate(ctx, rg, resourceName, armnetwork.SecurityGroup{
		Location: location,
		Properties: &armnetwork.SecurityGroupPropertiesFormat{
			SecurityRules: mergeSSHRules(existing, allowed),
		},
	}, nil)

	resp, err := await(ctx, a, "writing network security group", poller, err)
	if err != nil {
		return nil, err
	}

	return &resp.SecurityGroup, nil
}

// boxFirewall is a box's network security group, as read at the start of a
// firewall operation, with what changing it needs.
type boxFirewall struct {
	c   *clients
	rg  string
	nsg *armnetwork.SecurityGroup
}

// boxNSG reads the box's network security group, once its resource group is
// known to be the box's. write says whether the caller will change it.
func (a *azureProvider) boxNSG(ctx context.Context, req provider.Request, write bool) (*boxFirewall, error) {
	if _, err := provider.RequireKeyID(req); err != nil {
		return nil, err
	}

	c, err := a.clientsFor(req)
	if err != nil {
		return nil, err
	}

	rg, err := requireProviderData(req.Box, KeyResourceGroup, "resource group")
	if err != nil {
		return nil, err
	}

	// Opening another box's firewall exposes it, and closing it can lock its
	// owner out. A group that is gone is left to the NSG read to report.
	action := "read the firewall in it"
	if write {
		action = "change the firewall in it"
	}

	if _, err := a.checkRecordedGroup(ctx, c, req, rg, action); err != nil {
		return nil, err
	}

	resp, err := c.nsgs.Get(ctx, rg, resourceName, nil)
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("network security group %s/%s: %w", rg, resourceName, provider.ErrNoFirewall)
		}

		return nil, fmt.Errorf("getting network security group: %w", err)
	}

	return &boxFirewall{c: c, rg: rg, nsg: &resp.SecurityGroup}, nil
}

// setSSHRules rewrites the box's NSG so that inbound SSH is permitted only
// from allowed.
func (a *azureProvider) setSSHRules(ctx context.Context, fw *boxFirewall, allowed []string) error {
	_, err := a.writeSSHRules(ctx, fw.c, fw.rg, fw.nsg.Location, fw.nsg, allowed)

	return err
}

// AllowSSH implements provider.Firewaller.
func (a *azureProvider) AllowSSH(ctx context.Context, req provider.Request, cidr string) (bool, error) {
	cidr, err := provider.NormaliseCIDR(cidr)
	if err != nil {
		return false, err
	}

	fw, err := a.boxNSG(ctx, req, true)
	if err != nil {
		return false, err
	}

	current := currentSSHCIDRs(fw.nsg)

	added := !slices.ContainsFunc(current, func(existing string) bool { return sameSource(existing, cidr) })
	if added {
		if err := a.setSSHRules(ctx, fw, append(current, cidr)); err != nil {
			return false, err
		}
	}

	// An allowance in a group attached to nothing allows nothing, and
	// 'firewall ls' tells the user this command attaches the group.
	return added, a.attachNSG(ctx, fw)
}

// attachNSG attaches the box's security group to its network interface if
// the group is attached to nothing, as after it was detached in the portal.
func (a *azureProvider) attachNSG(ctx context.Context, fw *boxFirewall) error {
	if nsgAttached(fw.nsg) {
		return nil
	}

	nic, err := fw.c.nics.Get(ctx, fw.rg, resourceName, nil)
	if err != nil {
		return fmt.Errorf("getting the box's network interface: %w", err)
	}

	if nic.Properties == nil {
		nic.Properties = &armnetwork.InterfacePropertiesFormat{}
	}

	nic.Properties.NetworkSecurityGroup = &armnetwork.SecurityGroup{ID: fw.nsg.ID}

	a.log.Warn("the box's network security group was detached; attaching it", "resource_group", fw.rg)

	poller, err := fw.c.nics.BeginCreateOrUpdate(ctx, fw.rg, resourceName, nic.Interface, nil)
	_, err = await(ctx, a, "attaching the network security group", poller, err)

	return err
}

// nsgAttached reports whether a security group protects anything.
func nsgAttached(nsg *armnetwork.SecurityGroup) bool {
	p := nsg.Properties

	return p != nil && (len(p.NetworkInterfaces) > 0 || len(p.Subnets) > 0)
}

// RevokeSSH implements provider.Firewaller.
func (a *azureProvider) RevokeSSH(ctx context.Context, req provider.Request, cidr string) (bool, error) {
	target, err := provider.NormaliseCIDR(cidr)
	if err != nil {
		return false, err
	}

	fw, err := a.boxNSG(ctx, req, true)
	if err != nil {
		return false, err
	}

	current := currentSSHCIDRs(fw.nsg)

	remaining := slices.DeleteFunc(slices.Clone(current), func(existing string) bool {
		return sameSource(existing, target)
	})

	if len(remaining) == len(current) {
		return false, nil
	}

	if err := a.setSSHRules(ctx, fw, remaining); err != nil {
		return false, err
	}

	return true, nil
}

// RevokeAllSSH implements provider.Firewaller.
//
// The codebox rule is removed outright, so this works whatever its sources
// are -- including forms such as "*" or a service tag, which RevokeSSH cannot
// name because they are not CIDRs.
func (a *azureProvider) RevokeAllSSH(ctx context.Context, req provider.Request) ([]string, error) {
	fw, err := a.boxNSG(ctx, req, true)
	if err != nil {
		return nil, err
	}

	current := currentSSHCIDRs(fw.nsg)
	if len(current) == 0 {
		return nil, nil
	}

	if err := a.setSSHRules(ctx, fw, nil); err != nil {
		return nil, err
	}

	return current, nil
}

// ListSSHRules implements provider.Firewaller.
//
// The box's public IP is Standard SKU, which admits no inbound traffic that
// no security group allows. A group attached to nothing allows nothing, so
// its rules are not listed; and a box with no group at all has no allowances
// either, rather than no firewall -- which would tell the user every port was
// reachable when none is.
func (a *azureProvider) ListSSHRules(ctx context.Context, req provider.Request) ([]string, error) {
	fw, err := a.boxNSG(ctx, req, false)
	if errors.Is(err, provider.ErrNoFirewall) {
		a.log.Warn("the box's network security group does not exist, so its public IP admits no inbound traffic; "+
			"'codebox up --recreate' creates it again", "name", req.Box.Name)

		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	if !nsgAttached(fw.nsg) {
		a.log.Warn("the box's network security group is detached, so its rules do not apply and, unless another "+
			"group was attached in its place, its public IP admits no inbound traffic; "+
			"'codebox firewall allow' attaches it again", "name", req.Box.Name, "resource_group", fw.rg)

		return nil, nil
	}

	return currentSSHCIDRs(fw.nsg), nil
}

// sameSource reports whether an NSG source prefix denotes the normalised CIDR.
//
// Prefixes added in the portal need not be in canonical form -- "203.0.113.7"
// rather than "203.0.113.7/32" -- and comparing raw strings would make
// revoking such an entry silently do nothing.
func sameSource(existing, cidr string) bool {
	if existing == cidr {
		return true
	}

	norm, err := provider.NormaliseCIDR(existing)

	return err == nil && norm == cidr
}
