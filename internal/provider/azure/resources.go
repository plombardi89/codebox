package azure

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"

	"github.com/plombardi89/codebox/internal/provider"
)

// errGroupGone is returned by boxVM when the resource group it lists the VMs
// of was deleted since it was listed.
var errGroupGone = errors.New("resource group not found")

// boxResources are a box's resources, as captured finds them. A nil field is
// a resource the box does not have, or no longer has.
type boxResources struct {
	group *armresources.ResourceGroup

	// vm is the box's VM, with its instance view.
	vm *armcompute.VirtualMachine
}

// Group deletion outlives the VM. Azure's state survives the command that
// requested deletion and is visible from every machine.
func groupStatus(group *armresources.ResourceGroup) string {
	if group == nil || group.Properties == nil {
		return ""
	}

	switch strings.ToLower(deref(group.Properties.ProvisioningState)) {
	case "deleting":
		return provider.StatusDeleting
	case "failed", "deletefailed":
		return provider.StatusFailed
	}

	return ""
}

// Find implements provider.Provider: it reads every resource group tagged as
// the box's, on every page, and the VMs in the one that is.
func (a *azureProvider) Find(ctx context.Context, cfg provider.Config, name string) (*provider.Box, error) {
	c, err := a.clientsForConfig(cfg)
	if err != nil {
		return nil, err
	}

	boxes, err := listGroups(ctx, c, tagFilter(provider.LabelBox, name))
	if err != nil {
		return nil, err
	}

	groups, ok := boxes[name]
	if !ok {
		return nil, nil
	}

	return a.assemble(ctx, c, name, groups)
}

// List implements provider.Provider.
func (a *azureProvider) List(ctx context.Context, cfg provider.Config) ([]*provider.Box, error) {
	c, err := a.clientsForConfig(cfg)
	if err != nil {
		return nil, err
	}

	boxes, err := listGroups(ctx, c, tagFilter(provider.LabelManaged, "true"))
	if err != nil {
		return nil, err
	}

	out := make([]*provider.Box, 0, len(boxes))

	for _, name := range slices.Sorted(maps.Keys(boxes)) {
		b, err := a.assemble(ctx, c, name, boxes[name])

		switch {
		case errors.Is(err, provider.ErrLegacy):
			b = &provider.Box{Name: name, Provider: Name, Status: provider.StatusLegacy}
		case errors.Is(err, provider.ErrConflict):
			b = &provider.Box{Name: name, Provider: Name, Status: provider.StatusConflict}
		case err != nil:
			return nil, err
		case b == nil:
			continue
		}

		out = append(out, b)
	}

	return out, nil
}

// tagFilter returns the filter that selects, of a subscription's resource
// groups, those whose tag name has value. OData quotes a quote by doubling
// it.
func tagFilter(name, value string) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

	return "tagName eq " + quote(name) + " and tagValue eq " + quote(value)
}

// listGroups reads every resource group filter selects, on every page, and
// returns them by the box their tags mark them as created for, by this
// codebox or an earlier one.
func listGroups(ctx context.Context, c *clients, filter string) (map[string][]*armresources.ResourceGroup, error) {
	boxes := map[string][]*armresources.ResourceGroup{}

	pager := c.groups.NewListPager(&armresources.ResourceGroupsClientListOptions{Filter: to.Ptr(filter)})

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing the resource groups of subscription %s: %w", c.subID, err)
		}

		for _, g := range page.Value {
			if g == nil {
				continue
			}

			if name, ok := provider.BoxOf(tagsOf(g.Tags)); ok {
				boxes[name] = append(boxes[name], g)
			}
		}
	}

	return boxes, nil
}

// assemble returns the box name, whose resource groups are groups, with the
// VM in its group. A box with a group an earlier codebox tagged is
// provider.ErrLegacy, and one with two groups, or two VMs, is
// provider.ErrConflict. It returns nil if the box's group was deleted while
// it was read.
func (a *azureProvider) assemble(
	ctx context.Context, c *clients, name string, groups []*armresources.ResourceGroup,
) (*provider.Box, error) {
	var legacy, names []string

	for _, g := range groups {
		names = append(names, deref(g.Name))

		if provider.IsLegacy(tagsOf(g.Tags), name) {
			legacy = append(legacy, deref(g.Name))
		}
	}

	if len(legacy) > 0 {
		return nil, fmt.Errorf("box %q: resource group %s: %w; delete it with that release, or in the Azure portal",
			name, strings.Join(legacy, ", "), provider.ErrLegacy)
	}

	if len(groups) > 1 {
		return nil, fmt.Errorf("box %q: resource groups %s: %w; delete the ones that are not the box's in the Azure "+
			"portal", name, strings.Join(names, ", "), provider.ErrConflict)
	}

	group := groups[0]
	rg := deref(group.Name)

	b := &provider.Box{Name: name, Provider: Name, Status: provider.StatusIncomplete, Resources: map[string]string{
		KeyResourceGroup:  rg,
		KeySubscriptionID: c.subID,
	}}

	if location := deref(group.Location); location != "" {
		b.Resources[KeyLocation] = location
	}

	// What the box was created with, as its VM says, or, without one, as
	// its group does.
	tags := tagsOf(group.Tags)

	status := groupStatus(group)
	if status == provider.StatusDeleting {
		b.Status, b.Profile = status, tags[provider.LabelProfile]

		return b, nil
	}

	vm, err := boxVM(ctx, c, rg, name)
	if errors.Is(err, errGroupGone) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}

	if vm != nil {
		tags = tagsOf(vm.Tags)
		powerState := powerStateOf(vm)

		b.Resources[KeyVMName] = deref(vm.Name)
		b.VMID = vmIDOf(vm)
		b.Image = imageOf(vm)
		b.Status = statusOf(powerState)

		if powerState == "stopped" && status == "" {
			a.log.Warn("VM is stopped but still allocated, so it is still billed; 'codebox down' deallocates it",
				"name", name)
		}
	}

	if status == provider.StatusFailed {
		b.Status = status

		a.log.Warn("resource group operation failed; check the Azure activity log before retrying", "name", name)
	}

	b.Profile = tags[provider.LabelProfile]

	if size := tags[tagVMSize]; size != "" {
		b.Resources[KeyVMSize] = size
	}

	return b, nil
}

// boxVM returns the VM tagged as the box name's in its resource group rg,
// with its instance view, or nil if it has none. It reads every page of the
// group's VMs: two tagged as the box's are provider.ErrConflict, and one an
// earlier codebox tagged as the box's is provider.ErrLegacy, as its group
// would be.
func boxVM(ctx context.Context, c *clients, rg, name string) (*armcompute.VirtualMachine, error) {
	var owned, legacy []string

	pager := c.vms.NewListPager(rg, nil)

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if isNotFound(err) {
			return nil, errGroupGone
		} else if err != nil {
			return nil, fmt.Errorf("listing the VMs in resource group %s: %w", rg, err)
		}

		for _, vm := range page.Value {
			if vm == nil {
				continue
			}

			switch tags := tagsOf(vm.Tags); {
			case provider.OwnedBy(tags, name):
				owned = append(owned, deref(vm.Name))
			case provider.IsLegacy(tags, name):
				legacy = append(legacy, deref(vm.Name))
			}
		}
	}

	if len(legacy) > 0 {
		return nil, fmt.Errorf("box %q: VM %s in resource group %s: %w; delete it with that release, or in the "+
			"Azure portal", name, strings.Join(legacy, ", "), rg, provider.ErrLegacy)
	}

	switch len(owned) {
	case 0:
		return nil, nil
	case 1:
	default:
		return nil, fmt.Errorf("box %q: VMs %s in resource group %s: %w; delete the ones that are not the box's in "+
			"the Azure portal", name, strings.Join(owned, ", "), rg, provider.ErrConflict)
	}

	// A list has no instance view, which says whether the VM is running.
	return getVM(ctx, c, rg, owned[0])
}

// getVM fetches the VM vmName in resource group rg, with its instance view.
// It returns nil if there is no such VM.
func getVM(ctx context.Context, c *clients, rg, vmName string) (*armcompute.VirtualMachine, error) {
	resp, err := c.vms.Get(ctx, rg, vmName, &armcompute.VirtualMachinesClientGetOptions{
		Expand: to.Ptr(armcompute.InstanceViewTypesInstanceView),
	})

	switch {
	case isNotFound(err):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("getting VM %s: %w", vmName, err)
	}

	return &resp.VirtualMachine, nil
}

// captured fetches the resources Find found for box: its resource group and
// the VM in it, by the names Find found them under. Every operation calls it
// before it acts on either, and acts on nothing else: neither is looked for
// again. Each is given a fresh name when it is created, so one of the name
// is the one Find found, unless its tags say otherwise -- or, for the VM,
// its ID does. One that is gone since is nil, and one no longer tagged as
// the box's is refused (provider.ErrNotOwned).
//
// Everything of a box's is in its group, so a group that is gone leaves
// nothing of the box, and its VM is not looked for.
func captured(ctx context.Context, c *clients, box *provider.Box) (*boxResources, error) {
	res := &boxResources{}

	rg := box.Resources[KeyResourceGroup]
	if rg == "" {
		return res, nil
	}

	resp, err := c.groups.Get(ctx, rg, nil)

	switch {
	case isNotFound(err):
		return res, nil
	case err != nil:
		return nil, fmt.Errorf("looking up resource group %s: %w", rg, err)
	case !provider.OwnedBy(tagsOf(resp.Tags), box.Name):
		return nil, fmt.Errorf("resource group %s of box %q is no longer tagged as the box's: %w", rg, box.Name,
			provider.ErrNotOwned)
	}

	res.group = &resp.ResourceGroup

	vmName := box.Resources[KeyVMName]
	if vmName == "" || groupStatus(res.group) == provider.StatusDeleting {
		return res, nil
	}

	vm, err := getVM(ctx, c, rg, vmName)
	if err != nil {
		return nil, err
	}

	if vm != nil {
		if err := checkVM(box, vmName, vm); err != nil {
			return nil, err
		}
	}

	res.vm = vm

	return res, nil
}

// checkVM refuses vm, fetched under vmName, the name of the VM Find found
// for box, if it is not that VM: no longer tagged as the box's
// (provider.ErrNotOwned), or another made under its name since
// (provider.ErrConflict).
func checkVM(box *provider.Box, vmName string, vm *armcompute.VirtualMachine) error {
	switch {
	case !provider.OwnedBy(tagsOf(vm.Tags), box.Name):
		return fmt.Errorf("VM %s of box %q is no longer tagged as the box's: %w", vmName, box.Name,
			provider.ErrNotOwned)
	case box.VMID != "" && vmIDOf(vm) != box.VMID:
		return fmt.Errorf("VM %s of box %q is another VM than the one the box was looked up with, made "+
			"since under its name: %w; run the command again", vmName, box.Name, provider.ErrConflict)
	}

	return nil
}
