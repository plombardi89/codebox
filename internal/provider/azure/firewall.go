package azure

import (
	"context"
	"fmt"
	"strings"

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

// An Azure VM has a public address, so the box has a cloud firewall.
var (
	_ provider.FirewallStore = (*azureProvider)(nil)
	_ provider.TailscaleSSH  = (*azureProvider)(nil)
)

// OpenFirewall implements provider.FirewallStore.
func (a *azureProvider) OpenFirewall(ctx context.Context, req provider.Request) (provider.BoxFirewall, error) {
	b, err := a.resolve(ctx, req)
	if err != nil {
		return nil, err
	}

	if b.vm == nil {
		return nil, fmt.Errorf("box %q has no VM for a firewall to protect: %w", req.Box.Name, provider.ErrNeedsCreate)
	}

	return a.readFirewall(ctx, b)
}

// readFirewall reads the box's network security group, and the network
// interface it protects the VM through, in b, the box's resource group.
func (a *azureProvider) readFirewall(ctx context.Context, b *boxGroup) (*boxFirewall, error) {
	fw := &boxFirewall{a: a, b: b}

	switch resp, err := b.c.nsgs.Get(ctx, b.name, resourceName, nil); {
	case err == nil:
		fw.nsg = &resp.SecurityGroup
	case !isNotFound(err):
		return nil, fmt.Errorf("getting network security group: %w", err)
	}

	switch resp, err := b.c.nics.Get(ctx, b.name, resourceName, nil); {
	case err == nil:
		fw.nic = &resp.Interface
	case !isNotFound(err):
		return nil, fmt.Errorf("getting the box's network interface: %w", err)
	}

	return fw, nil
}

// unsharedFirewall reads the box's network security group, as readFirewall
// does, for a create, which writes codebox's rule in it and attaches it to
// the box's network interface: it refuses a group that is shared, as a
// firewall operation does (see provider.CheckUnshared). It returns the
// group, or nil if the box has none.
func (a *azureProvider) unsharedFirewall(ctx context.Context, b *boxGroup, name string) (*armnetwork.SecurityGroup, error) {
	fw, err := a.readFirewall(ctx, b)
	if err != nil {
		return nil, err
	}

	if err := provider.CheckUnshared(fw.State(), name); err != nil {
		return nil, err
	}

	return fw.nsg, nil
}

// boxFirewall is the box's network security group, as OpenFirewall read it.
type boxFirewall struct {
	a *azureProvider
	b *boxGroup

	// nsg is the box's security group, and nic the box's network interface,
	// which it protects the VM through; either is nil if the box has none.
	nsg *armnetwork.SecurityGroup
	nic *armnetwork.Interface
}

// State implements provider.BoxFirewall.
//
// The box's public IP is Standard SKU, which admits no inbound traffic that
// no security group allows.
func (f *boxFirewall) State() provider.FirewallState {
	st := provider.FirewallState{Name: "network security group " + f.b.name + "/" + resourceName}

	if f.nsg != nil {
		st.Sources = currentSSHCIDRs(f.nsg)
	}

	st.Attachment = f.attachment()

	return st
}

// attachment tells what the box's security group is attached to. The box's
// network interface going through another group in its place is as much a
// group of someone else's as ours being attached to anything but the box's
// interface: attaching ours would replace it.
func (f *boxFirewall) attachment() provider.Attachment {
	var viaNIC string

	if f.nic != nil && f.nic.Properties != nil && f.nic.Properties.NetworkSecurityGroup != nil &&
		f.nic.Properties.NetworkSecurityGroup.ID != nil {
		viaNIC = *f.nic.Properties.NetworkSecurityGroup.ID
	}

	if f.nsg == nil {
		if viaNIC != "" {
			return provider.FirewallShared
		}

		return provider.FirewallMissing
	}

	ours := ""
	if f.nsg.ID != nil {
		ours = *f.nsg.ID
	}

	if viaNIC != "" && !strings.EqualFold(viaNIC, ours) {
		return provider.FirewallShared
	}

	if p := f.nsg.Properties; p != nil {
		if len(p.Subnets) > 0 {
			return provider.FirewallShared
		}

		for _, nic := range p.NetworkInterfaces {
			if f.nic == nil || nic == nil || nic.ID == nil || f.nic.ID == nil || !strings.EqualFold(*nic.ID, *f.nic.ID) {
				return provider.FirewallShared
			}
		}
	}

	if viaNIC != "" {
		return provider.FirewallAttached
	}

	return provider.FirewallDetached
}

// WriteSources implements provider.BoxFirewall.
func (f *boxFirewall) WriteSources(ctx context.Context, sources []string) error {
	location := f.b.group.Location
	if f.nsg != nil && f.nsg.Location != nil {
		location = f.nsg.Location
	}

	nsg, err := f.a.writeSSHRules(ctx, f.b.c, f.b.name, location, f.nsg, sources)
	if err != nil {
		return err
	}

	f.nsg = nsg

	return nil
}

// Attach implements provider.BoxFirewall, attaching the box's security group
// to its network interface.
func (f *boxFirewall) Attach(ctx context.Context) error {
	if f.nsg == nil {
		return fmt.Errorf("box %q has no network security group to attach", f.b.name)
	}

	if f.nic == nil {
		return fmt.Errorf("box %q has no network interface to attach its network security group to", f.b.name)
	}

	nic := *f.nic
	if nic.Properties == nil {
		nic.Properties = &armnetwork.InterfacePropertiesFormat{}
	} else {
		props := *nic.Properties
		nic.Properties = &props
	}

	nic.Properties.NetworkSecurityGroup = &armnetwork.SecurityGroup{ID: f.nsg.ID}

	f.a.log.Warn("attaching the box's network security group, which was not attached to its network interface",
		"resource_group", f.b.name)

	poller, err := f.b.c.nics.BeginCreateOrUpdate(ctx, f.b.name, resourceName, nic, nil)
	_, err = await(ctx, f.a, "attaching the network security group", poller, err)

	return err
}
