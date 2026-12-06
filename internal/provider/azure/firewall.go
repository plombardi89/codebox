package azure

import (
	"context"
	"fmt"
	"slices"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"

	"github.com/plombardi89/codebox/internal/provider"
)

// nsgName is the name of the network security group codebox creates per box.
const nsgName = "codebox"

// nicName is the name of the box's network interface.
const nicName = "codebox"

// sshRuleName is the NSG rule permitting inbound SSH.
const sshRuleName = "allow-ssh"

// sshRulePriority is the priority of the inbound SSH rule.
const sshRulePriority = 100

// sshSecurityRules builds the inbound rule set for the given source ranges.
//
// An empty slice produces no rules at all. An Azure NSG denies inbound traffic
// that no rule permits, so this is the deny-all default: boxes are reached
// over Tailscale and public SSH is a deliberate break-glass action.
//
// The previous implementation always emitted a rule with
// SourceAddressPrefix "*", which in NSG semantics matches every source address
// and is equivalent to 0.0.0.0/0 plus ::/0. The restrictive alternative was
// reachable only for identities whose UPN ended in @microsoft.com, and that
// check failed open for service principals and managed identities, which have
// no UPN at all -- so every CI and automation run got the wide-open rule.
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

// setSSHRules rewrites the box's NSG so that inbound SSH is permitted only
// from allowed.
func (a *azureProvider) setSSHRules(ctx context.Context, req provider.Request, allowed []string) error {
	subID, cred, err := a.authFor(req)
	if err != nil {
		return err
	}

	rg, err := requireProviderData(req.Box, KeyResourceGroup, "resource group")
	if err != nil {
		return err
	}

	nsgClient, err := armnetwork.NewSecurityGroupsClient(subID, cred, a.clientOptions)
	if err != nil {
		return fmt.Errorf("creating NSG client: %w", err)
	}

	existing, err := nsgClient.Get(ctx, rg, nsgName, nil)
	if err != nil {
		return fmt.Errorf("getting network security group: %w", err)
	}

	location := ""
	if existing.Location != nil {
		location = *existing.Location
	}

	poller, err := nsgClient.BeginCreateOrUpdate(ctx, rg, nsgName, armnetwork.SecurityGroup{
		Location: to.Ptr(location),
		Properties: &armnetwork.SecurityGroupPropertiesFormat{
			SecurityRules: mergeSSHRules(&existing.SecurityGroup, allowed),
		},
	}, nil)
	if err != nil {
		return fmt.Errorf("updating network security group: %w", err)
	}

	if _, err := poller.PollUntilDone(ctx, a.pollOptions()); err != nil {
		return fmt.Errorf("waiting for network security group update: %w", err)
	}

	return nil
}

// fetchNSG reads the box's network security group.
func (a *azureProvider) fetchNSG(ctx context.Context, subID string, cred azcore.TokenCredential, rg string) (*armnetwork.SecurityGroup, error) {
	client, err := armnetwork.NewSecurityGroupsClient(subID, cred, a.clientOptions)
	if err != nil {
		return nil, fmt.Errorf("creating NSG client: %w", err)
	}

	resp, err := client.Get(ctx, rg, nsgName, nil)
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("network security group %s/%s: %w", rg, nsgName, provider.ErrNoFirewall)
		}

		return nil, fmt.Errorf("getting network security group: %w", err)
	}

	return &resp.SecurityGroup, nil
}

// AllowSSH implements provider.Firewaller.
func (a *azureProvider) AllowSSH(ctx context.Context, req provider.Request, cidr string) (bool, error) {
	cidr, err := provider.NormaliseCIDR(cidr)
	if err != nil {
		return false, err
	}

	current, err := a.currentRules(ctx, req)
	if err != nil {
		return false, err
	}

	added := false

	if !slices.ContainsFunc(current, func(existing string) bool { return sameSource(existing, cidr) }) {
		if err := a.setSSHRules(ctx, req, append(current, cidr)); err != nil {
			return false, err
		}

		added = true
	}

	// An allowance in a group protecting nothing restricts nothing, and
	// 'firewall ls' tells the user this command attaches one.
	if err := a.attachNSG(ctx, req); err != nil {
		return added, err
	}

	return added, nil
}

// attachNSG attaches the box's security group to its network interface if
// the group protects nothing, as after it was detached in the portal.
func (a *azureProvider) attachNSG(ctx context.Context, req provider.Request) error {
	nsg, err := a.boxNSG(ctx, req)
	if err != nil {
		return err
	}

	if nsgAttached(nsg) {
		return nil
	}

	subID, cred, err := a.authFor(req)
	if err != nil {
		return err
	}

	rg, err := requireProviderData(req.Box, KeyResourceGroup, "resource group")
	if err != nil {
		return err
	}

	nicClient, err := armnetwork.NewInterfacesClient(subID, cred, a.clientOptions)
	if err != nil {
		return fmt.Errorf("creating NIC client: %w", err)
	}

	nic, err := nicClient.Get(ctx, rg, nicName, nil)
	if err != nil {
		return fmt.Errorf("getting the box's network interface: %w", err)
	}

	if nic.Properties == nil {
		nic.Properties = &armnetwork.InterfacePropertiesFormat{}
	}

	nic.Properties.NetworkSecurityGroup = &armnetwork.SecurityGroup{ID: nsg.ID}

	a.log.Warn("the box's network security group was detached; attaching it", "resource_group", rg)

	poller, err := nicClient.BeginCreateOrUpdate(ctx, rg, nicName, nic.Interface, nil)
	if err != nil {
		return fmt.Errorf("attaching the network security group: %w", err)
	}

	if _, err := poller.PollUntilDone(ctx, a.pollOptions()); err != nil {
		return fmt.Errorf("waiting for the network security group to attach: %w", err)
	}

	return nil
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

	current, err := a.currentRules(ctx, req)
	if err != nil {
		return false, err
	}

	remaining := slices.DeleteFunc(slices.Clone(current), func(existing string) bool {
		return sameSource(existing, target)
	})

	if len(remaining) == len(current) {
		return false, nil
	}

	if err := a.setSSHRules(ctx, req, remaining); err != nil {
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
	current, err := a.currentRules(ctx, req)
	if err != nil {
		return nil, err
	}

	if len(current) == 0 {
		return nil, nil
	}

	if err := a.setSSHRules(ctx, req, nil); err != nil {
		return nil, err
	}

	return current, nil
}

// ListSSHRules implements provider.Firewaller.
//
// A security group attached to nothing protects nothing, and Azure lets all
// inbound traffic reach a NIC with no group. Listing its rules anyway told
// the user the box was reachable over Tailscale only while every port was
// open, so that is reported as no firewall at all.
func (a *azureProvider) ListSSHRules(ctx context.Context, req provider.Request) ([]string, error) {
	nsg, err := a.boxNSG(ctx, req)
	if err != nil {
		return nil, err
	}

	if !nsgAttached(nsg) {
		return nil, fmt.Errorf("network security group %s is not attached to the box's network interface: %w",
			nsgName, provider.ErrNoFirewall)
	}

	return currentSSHCIDRs(nsg), nil
}

// currentRules reads the source prefixes of the box's SSH rule.
func (a *azureProvider) currentRules(ctx context.Context, req provider.Request) ([]string, error) {
	nsg, err := a.boxNSG(ctx, req)
	if err != nil {
		return nil, err
	}

	return currentSSHCIDRs(nsg), nil
}

// boxNSG reads the box's network security group.
func (a *azureProvider) boxNSG(ctx context.Context, req provider.Request) (*armnetwork.SecurityGroup, error) {
	subID, cred, err := a.authFor(req)
	if err != nil {
		return nil, err
	}

	rg, err := requireProviderData(req.Box, KeyResourceGroup, "resource group")
	if err != nil {
		return nil, err
	}

	return a.fetchNSG(ctx, subID, cred, rg)
}

// sameSource reports whether an NSG source prefix denotes the normalised CIDR.
//
// Prefixes added in the portal need not be in canonical form -- "203.0.113.7"
// rather than "203.0.113.7/32" -- and comparing raw strings made revoking such
// an entry silently do nothing.
func sameSource(existing, cidr string) bool {
	if existing == cidr {
		return true
	}

	norm, err := provider.NormaliseCIDR(existing)

	return err == nil && norm == cidr
}
