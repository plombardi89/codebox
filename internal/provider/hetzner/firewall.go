package hetzner

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
)

// KeyFirewallID is the key of Box.Resources that holds the ID of the box's
// firewall.
const KeyFirewallID = "firewall_id"

// ensureFirewall returns fw, the box's firewall, creating it, with labels,
// if it is nil.
//
// The firewall has no rules: Hetzner then denies all inbound traffic, and
// the box is reached over the tailnet alone. A firewall it creates is
// recorded in box.
func (h *hetznerProvider) ensureFirewall(
	ctx context.Context, client *hcloud.Client, box *provider.Box, fw *hcloud.Firewall, labels map[string]string,
) (*hcloud.Firewall, error) {
	if fw != nil {
		return fw, nil
	}

	name := boxname.HostPrefix + box.Name
	h.log.Debug("creating firewall", "name", name)

	result, _, err := client.Firewall.Create(ctx, hcloud.FirewallCreateOpts{Name: name, Labels: labels})
	if err != nil {
		return nil, fmt.Errorf("creating firewall %s: %w", name, err)
	}

	box.Resources[KeyFirewallID] = strconv.FormatInt(result.Firewall.ID, 10)

	if err := client.Action.WaitFor(ctx, result.Actions...); err != nil {
		return nil, fmt.Errorf("waiting for firewall %s to be created: %w", name, err)
	}

	return result.Firewall, nil
}

// errFirewallChanged reports a box's firewall that is no longer as codebox
// made it: it has rules, which let something in, or it protects something
// else than the box's server.
var errFirewallChanged = errors.New("the box's firewall is not as codebox made it")

// checkFirewall checks that fw, the firewall of the box name, whose server
// is serverID, 0 for none, is as codebox made it: with no rules, and
// attached to nothing but that server. A firewall that is not is not
// codebox's alone to use, nor to delete.
func checkFirewall(fw *hcloud.Firewall, serverID int64, name string) error {
	if len(fw.Rules) > 0 {
		return fmt.Errorf("firewall %s of box %q has rules, which codebox does not make: %w; remove them in the "+
			"Hetzner console", fw.Name, name, errFirewallChanged)
	}

	return checkAttached(fw, serverID, name)
}

// checkAttached checks that fw, the firewall of the box name, whose server
// is serverID, 0 for none, is attached to nothing but that server.
func checkAttached(fw *hcloud.Firewall, serverID int64, name string) error {
	for _, applied := range fw.AppliedTo {
		if applied.Type != hcloud.FirewallResourceTypeServer || applied.Server == nil || applied.Server.ID != serverID {
			return fmt.Errorf("firewall %s of box %q protects something else than the box's server: %w",
				fw.Name, name, errFirewallChanged)
		}
	}

	return nil
}

// firewallDrift describes how the firewalls protecting server, the box's,
// differ from what codebox made: the box's firewall fw alone, with no
// rules. It returns "" for none.
func firewallDrift(server *hcloud.Server, fw *hcloud.Firewall) string {
	var applied []int64

	for _, s := range server.PublicNet.Firewalls {
		if s != nil {
			applied = append(applied, s.Firewall.ID)
		}
	}

	switch {
	case fw == nil:
		return "the box has no firewall of its own"
	case !slices.Contains(applied, fw.ID):
		return fmt.Sprintf("its firewall, %s, is not applied to its server", fw.Name)
	case len(applied) > 1:
		return "other firewalls than its own are applied to its server"
	case len(fw.Rules) > 0:
		return fmt.Sprintf("its firewall, %s, has rules", fw.Name)
	}

	return ""
}

// deleteFirewall removes the box's firewall, if it has one, and clears it
// from box.Resources. Rules added to it since codebox made it go with it.
//
// serverID is the box's server, which has just been deleted; a stale
// attachment to it is removed first, since an attached firewall cannot be
// deleted. An attachment to anything else means the firewall protects
// something else than the box, and it is left in place.
func (h *hetznerProvider) deleteFirewall(
	ctx context.Context, client *hcloud.Client, box *provider.Box, fw *hcloud.Firewall, serverID int64,
) error {
	if fw == nil {
		delete(box.Resources, KeyFirewallID)
		return nil
	}

	// Read again, and check it is still the box's, and protects nothing
	// else: deleting the server, which took a while, detached the firewall
	// from it -- and so does detaching it here, after which it is read and
	// checked again.
	name, id := fw.Name, fw.ID

	for detached := false; ; detached = true {
		var err error

		fw, _, err = client.Firewall.GetByID(ctx, id)

		switch {
		case err != nil:
			return fmt.Errorf("looking up firewall %s: %w", name, err)
		case fw == nil:
			delete(box.Resources, KeyFirewallID)
			return nil
		case !provider.OwnedBy(fw.Labels, box.Name):
			return fmt.Errorf("firewall %s of box %q is no longer labeled as the box's: %w; not deleting it", name,
				box.Name, provider.ErrNotOwned)
		}

		if err := checkAttached(fw, serverID, box.Name); err != nil {
			return fmt.Errorf("%w; not deleting it", err)
		}

		if serverID == 0 || len(fw.AppliedTo) == 0 {
			break
		}

		if detached {
			return fmt.Errorf("firewall %s is still attached to server %d once detached from it; not deleting it",
				name, serverID)
		}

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

	h.log.Debug("deleting firewall", "name", fw.Name)

	if _, err := client.Firewall.Delete(ctx, fw); err != nil {
		return fmt.Errorf("deleting firewall %s: %w", fw.Name, err)
	}

	delete(box.Resources, KeyFirewallID)

	return nil
}
