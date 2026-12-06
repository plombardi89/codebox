package azure

import (
	"context"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"

	"github.com/plombardi89/codebox/internal/provider"
)

// groupOwner is whose a resource group is, as far as can be told.
type groupOwner int

const (
	// groupGone: the group does not exist.
	groupGone groupOwner = iota

	// groupBoxs: the group's tags carry the box's key.
	groupBoxs

	// groupAnotherBoxs: the group's tags carry another box's key, that of a
	// box of the same name on another machine.
	groupAnotherBoxs

	// groupUnmarked: the group's tags carry no key, so whose it is cannot
	// be told.
	groupUnmarked
)

// ownerOf reads the resource group rg and tells whose it is, for the box
// whose key has the ID keyID.
//
// A group's name comes from its box's name alone, and box names are only
// unique per data directory: another machine may own a box of the same name
// in the subscription. Nor does a box having recorded a group prove it is
// still the box's: the group may never have been created, or been deleted out
// of band, and its name taken since. Every group codebox creates carries its
// box's key in its tags, and only that says a group is the box's.
func (a *azureProvider) ownerOf(
	ctx context.Context, c *clients, rg, keyID string,
) (groupOwner, *armresources.ResourceGroup, error) {
	resp, err := c.groups.Get(ctx, rg, nil)
	if err != nil {
		if isNotFound(err) {
			return groupGone, nil, nil
		}

		return groupGone, nil, fmt.Errorf("looking up resource group %s: %w", rg, err)
	}

	group := &resp.ResourceGroup

	switch owner := tagValue(group.Tags, tagKey); {
	case taggedWithKey(group.Tags, keyID):
		return groupBoxs, group, nil
	case owner != "" && owner != keyID:
		return groupAnotherBoxs, group, nil
	default:
		return groupUnmarked, group, nil
	}
}

// taggedWithKey reports whether a resource group's tags mark it as created by
// codebox for the box whose key has the given ID.
func taggedWithKey(tags map[string]*string, keyID string) bool {
	return keyID != "" &&
		tagValue(tags, tagManaged) == "true" &&
		tagValue(tags, tagKey) == keyID
}

// checkRecordedGroup checks that the resource group the box's state records
// is still the box's before action -- "delete the VM in it", say -- acts on
// what is in it. See ownerOf.
//
// A group carrying another box's key, or none, is refused, whatever the
// action: what is in it may be another box's.
//
// It reports whether the group exists. One that does not has nothing in it to
// be anyone's, so the caller goes on to do what it does for a box whose
// resources are gone.
func (a *azureProvider) checkRecordedGroup(
	ctx context.Context, c *clients, req provider.Request, rg, action string,
) (bool, error) {
	name := req.Box.Name

	owner, _, err := a.ownerOf(ctx, c, rg, req.KeyID)
	if err != nil {
		return false, err
	}

	switch owner {
	case groupBoxs:
		return true, nil
	case groupAnotherBoxs:
		return true, errAnotherBoxsGroup(name, rg, action)
	case groupUnmarked:
		return true, errUnmarkedGroup(name, rg, action, req.KeyID)
	}

	return false, nil
}

// groupIsBoxs reports whether the resource group rg exists and is the box's,
// to be deleted with it. recorded says whether the box's state records the
// group, or rg is only the name codebox would have given it. See ownerOf.
//
// A group found by its name alone must also have been created by the caller.
//
// A group that provably is not the box's is left alone, and is no reason to
// fail: the box has nothing in it. That is one carrying another box's key, or
// any group if the box recorded none, since a group's name is recorded before
// anything is created in it. Where ownership cannot be told -- for a recorded
// group carrying no key -- that is an error.
func (a *azureProvider) groupIsBoxs(
	ctx context.Context, c *clients, req provider.Request, rg string, recorded bool,
) (bool, error) {
	const action = "delete it"

	st, keyID := req.Box, req.KeyID

	owner, group, err := a.ownerOf(ctx, c, rg, keyID)
	if err != nil {
		return false, err
	}

	switch owner {
	case groupGone:
		a.log.Info("the box has no resource group to delete", "name", st.Name, "resource_group", rg)
		return false, nil
	case groupUnmarked:
		if recorded {
			return false, errUnmarkedGroup(st.Name, rg, action, keyID)
		}
	case groupBoxs:
		if recorded {
			return true, nil
		}

		identity, err := identityFromCredential(ctx, c.cred)
		if err != nil {
			return false, fmt.Errorf("resolving Azure identity: %w", err)
		}

		if tagValue(group.Tags, tagUserID) == identity.ObjectID {
			return true, nil
		}
	case groupAnotherBoxs:
	}

	a.log.Warn("leaving a resource group that was not created for this box", "name", st.Name, "resource_group", rg)

	return false, nil
}

// errAnotherBoxsGroup refuses to act on a recorded group that carries another
// box's key.
func errAnotherBoxsGroup(name, rg, action string) error {
	return fmt.Errorf("resource group %s now belongs to another box: its tags carry another box's key, so box %q's "+
		"own group was deleted, or never created, and its name taken since; refusing to %s. "+
		"Remove this box's stale local record with 'codebox rm --forget %s'", rg, name, action, name)
}

// errUnmarkedGroup refuses to act on a recorded group that carries no key.
func errUnmarkedGroup(name, rg, action, keyID string) error {
	return fmt.Errorf("resource group %s is recorded as box %q's, but its tags do not mark it as the box's, so "+
		"codebox cannot tell whether it is; refusing to %s. If it is this box's, tag it %s=true and %s=%s in "+
		"Azure; if not, remove this box's stale local record with 'codebox rm --forget %s'",
		rg, name, action, tagManaged, tagKey, keyID, name)
}
