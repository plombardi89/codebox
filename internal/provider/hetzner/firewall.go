package hetzner

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// KeyFirewallID records the firewall attached to a box.
const KeyFirewallID = "firewall_id"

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

// ensureFirewall returns fw, the box's firewall, creating it if it is nil.
//
// The firewall has no rules: Hetzner then denies all inbound traffic, and
// the box is reached over the tailnet alone. A firewall it creates is
// recorded in req's box, and saved through req's checkpoint.
func (h *hetznerProvider) ensureFirewall(
	ctx context.Context, client *hcloud.Client, req provider.Request, fw *hcloud.Firewall,
) (*hcloud.Firewall, error) {
	st, key := req.Box, req.KeyID

	if fw != nil {
		return fw, checkFirewall(fw, recordedServerID(st), st.Name)
	}

	name := boxname.HostPrefix + st.Name
	h.log.Info("creating firewall", "name", name)

	result, _, err := client.Firewall.Create(ctx, hcloud.FirewallCreateOpts{
		Name:   name,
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

	for _, applied := range fw.AppliedTo {
		if applied.Type != hcloud.FirewallResourceTypeServer || applied.Server == nil || applied.Server.ID != serverID {
			return fmt.Errorf("firewall %s of box %q protects something else than the box's server: %w",
				fw.Name, name, errFirewallChanged)
		}
	}

	return nil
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

	if err := checkFirewall(fw, serverID, st.Name); err != nil {
		return fmt.Errorf("%w; not deleting it", err)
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
