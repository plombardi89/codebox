package azure

import (
	"context"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"

	"github.com/plombardi89/codebox/internal/provider"
)

// groupOwner is whose a resource group is, as far as can be told.
type groupOwner int

const (
	// groupGone: the group does not exist.
	groupGone groupOwner = iota

	// groupBoxs: the group's tags mark it as the box's.
	groupBoxs

	// groupAnotherBoxs: the group's tags mark it as another box's, such as
	// that of a box of the same name on another machine.
	groupAnotherBoxs

	// groupUnmarked: the group's tags carry no key, so whose it is cannot
	// be told.
	groupUnmarked
)

// ownerOf reads the resource group rg and tells whose it is, for the box
// called name whose key has the ID keyID.
//
// A group's name comes from its box's name alone, and box names are only
// unique per data directory: another machine may own a box of the same name
// in the subscription. Nor does a box having recorded a group prove it is
// still the box's: the group may never have been created, or been deleted out
// of band, and its name taken since. Every group codebox creates carries its
// box's name and key in its tags, and only that says a group is the box's.
func (a *azureProvider) ownerOf(
	ctx context.Context, c *clients, rg, name, keyID string,
) (groupOwner, *armresources.ResourceGroup, error) {
	resp, err := c.groups.Get(ctx, rg, nil)
	if err != nil {
		if isNotFound(err) {
			return groupGone, nil, nil
		}

		return groupGone, nil, fmt.Errorf("looking up resource group %s: %w", rg, err)
	}

	group := &resp.ResourceGroup

	switch {
	case provider.OwnedBy(tagsOf(group.Tags), name, keyID):
		return groupBoxs, group, nil
	case tagValue(group.Tags, provider.LabelKey) != "":
		return groupAnotherBoxs, group, nil
	default:
		return groupUnmarked, group, nil
	}
}

// boxGroup is a box's resource group, and the VM in it, as resolve found
// them.
type boxGroup struct {
	c *clients

	// name is the group's name: the one the box's state records, or the one
	// codebox gives a box's group if it records none.
	name string

	// group is the box's group, or nil if it has none.
	group *armresources.ResourceGroup

	// foreign reports that a group of the box's name exists but is not the
	// box's, such as that of a box of the same name on another machine. It
	// blocks creating the box's own.
	foreign bool

	// vm is the box's VM, with its instance view, or nil if it has none;
	// vmName is its name.
	vm     *armcompute.VirtualMachine
	vmName string
}

// resolve finds the box's resource group and the VM in it. Every operation
// calls it before it acts on anything in the group. See ownerOf.
//
// A group the box's state records must be marked as the box's, or nothing in
// it is touched (provider.ErrNotOwned), and must exist (provider.ErrNothingFound):
// every resource of a box is in its group, so a group that is gone leaves
// nothing of the box, and taking that as the box being deleted, when the
// subscription is not the box's or the credential cannot see the group, would
// have 'rm' forget a box that is still running.
//
// A box whose state records no group, as after a forced exit during its
// create, is looked for under the name codebox would have given its group,
// which is recorded if it is marked as the box's and was created by the
// caller.
func (a *azureProvider) resolve(ctx context.Context, req provider.Request) (*boxGroup, error) {
	keyID, err := provider.RequireKeyID(req)
	if err != nil {
		return nil, err
	}

	c, err := a.clientsFor(req)
	if err != nil {
		return nil, err
	}

	st := req.Box

	b := &boxGroup{c: c, name: st.ProviderData[KeyResourceGroup], vmName: st.ProviderData[KeyVMName]}

	recorded := b.name != ""
	if !recorded {
		b.name = rgPrefix + st.Name
	}

	if b.vmName == "" {
		b.vmName = resourceName
	}

	owner, group, err := a.ownerOf(ctx, c, b.name, st.Name, keyID)
	if err != nil {
		return nil, err
	}

	switch {
	case owner == groupGone && recorded:
		return nil, fmt.Errorf("resource group %s, recorded for box %q, does not exist in subscription %s: %w",
			b.name, st.Name, c.subID, provider.ErrNothingFound)

	case owner == groupGone:
		return b, nil

	case owner == groupAnotherBoxs && recorded:
		return nil, fmt.Errorf("resource group %s, recorded for box %q, is tagged as another box's: the box's own "+
			"group was deleted, or never created, and its name taken since: %w", b.name, st.Name, provider.ErrNotOwned)

	case owner == groupUnmarked && recorded:
		return nil, fmt.Errorf("resource group %s, recorded for box %q, is not tagged as the box's, so codebox "+
			"cannot tell whether it is (if it is, tag it %s=true, %s=%s and %s=%s in Azure): %w",
			b.name, st.Name, provider.LabelManaged, provider.LabelBox, st.Name, provider.LabelKey, keyID,
			provider.ErrNotOwned)

	case owner != groupBoxs:
		b.foreign = true

		return b, nil

	case !recorded:
		mine, err := createdByCaller(ctx, c, group)
		if err != nil || !mine {
			b.foreign = true

			return b, err
		}

		a.log.Warn("found the box's unrecorded resource group", "name", st.Name, "resource_group", b.name)

		st.EnsureProviderData()
		st.ProviderData[KeyResourceGroup] = b.name
		st.ProviderData[KeySubscriptionID] = c.subID
	}

	b.group = group

	vm, err := c.vms.Get(ctx, b.name, b.vmName, &armcompute.VirtualMachinesClientGetOptions{
		Expand: to.Ptr(armcompute.InstanceViewTypesInstanceView),
	})

	switch {
	case isNotFound(err):
		return b, nil
	case err != nil:
		return nil, fmt.Errorf("getting VM: %w", err)
	}

	b.vm = &vm.VirtualMachine

	if st.ProviderData[KeyVMName] == "" {
		st.ProviderData[KeyVMName] = b.vmName
	}

	return b, nil
}

// createdByCaller reports whether a resource group was created by the
// identity codebox runs as. A group the box's state does not record is
// recovered only if it was: its name alone proves nothing, and its tags are
// as easily copied.
func createdByCaller(ctx context.Context, c *clients, group *armresources.ResourceGroup) (bool, error) {
	identity, err := identityFromCredential(ctx, c.cred)
	if err != nil {
		return false, fmt.Errorf("resolving Azure identity: %w", err)
	}

	return tagValue(group.Tags, tagUserID) == identity.ObjectID, nil
}

// forgetResources drops the records of the box's resources, keeping the
// settings it was created with.
func forgetResources(pd map[string]string) {
	for _, k := range []string{KeyResourceGroup, KeyVMName, KeyKeyVaultName} {
		delete(pd, k)
	}
}
