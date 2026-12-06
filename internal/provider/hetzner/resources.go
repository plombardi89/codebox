package hetzner

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// boxResources are a box's resources, as resolve found them. A nil field is
// a resource the box does not have.
type boxResources struct {
	server   *hcloud.Server
	sshKey   *hcloud.SSHKey
	firewall *hcloud.Firewall

	// foreignServer and foreignFirewall are a server and firewall named as
	// the box's would be but labelled for another box, such as one of the
	// same name on another machine. Names are unique per project, so they
	// block creating the box's own.
	foreignServer, foreignFirewall bool
}

// resourceKeys are the ProviderData keys that record a box's resources, as
// opposed to the settings it was created with.
var resourceKeys = []string{KeyServerID, KeySSHKeyID, KeyFirewallID}

// resolve finds the box's resources. Every operation calls it before it acts
// on any of them.
//
// The resources the box's state records are looked up by ID. Hetzner never
// reuses an ID, so one found is the resource the box created -- but it must
// still be labelled as the box's, or nothing is done to it
// (provider.ErrNotOwned): the box's state may have been copied from another
// box's, or the labels changed. If none of them is found, the box is refused
// too (provider.ErrNothingFound): a token for another project finds none of
// them either, and acting as if they had been deleted would create a
// duplicate VM, or forget a running one.
//
// A resource the state does not record, as after a forced exit during a
// create, which saves nothing, is looked for by the name the box would have
// given it, and recorded if its labels show it is the box's.
func (h *hetznerProvider) resolve(ctx context.Context, client *hcloud.Client, req provider.Request) (*boxResources, error) {
	key, err := provider.RequireKeyID(req)
	if err != nil {
		return nil, err
	}

	st := req.Box
	res := &boxResources{}

	var found recordedLookup

	if res.server, err = lookUpRecorded(ctx, st, KeyServerID, "server", client.Server.GetByID,
		func(s *hcloud.Server) bool { return provider.OwnedBy(s.Labels, st.Name, key) }, &found); err != nil {
		return nil, err
	}

	if res.sshKey, err = lookUpRecorded(ctx, st, KeySSHKeyID, "SSH key", client.SSHKey.GetByID,
		func(k *hcloud.SSHKey) bool { return usableSSHKey(k.Labels, st.Name, key) }, &found); err != nil {
		return nil, err
	}

	if res.firewall, err = lookUpRecorded(ctx, st, KeyFirewallID, "firewall", client.Firewall.GetByID,
		func(fw *hcloud.Firewall) bool { return provider.OwnedBy(fw.Labels, st.Name, key) }, &found); err != nil {
		return nil, err
	}

	if len(found.recorded) > 0 && len(found.missing) == len(found.recorded) {
		return nil, fmt.Errorf("none of the resources recorded for box %q (%s) exist in the Hetzner project "+
			"HCLOUD_TOKEN is a token for: %w", st.Name, strings.Join(found.recorded, ", "), provider.ErrNothingFound)
	}

	if err := h.findUnrecorded(ctx, client, req, res); err != nil {
		return nil, err
	}

	return res, nil
}

// recordedLookup collects what lookUpRecorded looked for, and did not find.
type recordedLookup struct {
	recorded, missing []string
}

// lookUpRecorded fetches the resource recorded under key with get, and checks
// with owned that it is the box's. It returns nil if none is recorded, or the
// one recorded no longer exists.
func lookUpRecorded[T any](
	ctx context.Context, st *state.Box, key, what string,
	get func(context.Context, int64) (*T, *hcloud.Response, error),
	owned func(*T) bool, found *recordedLookup,
) (*T, error) {
	id, err := recordedID(st, key)
	if err != nil || id == 0 {
		return nil, err
	}

	desc := fmt.Sprintf("%s %d", what, id)
	found.recorded = append(found.recorded, desc)

	r, _, err := get(ctx, id)

	switch {
	case err != nil:
		return nil, fmt.Errorf("looking up %s: %w", desc, err)
	case r == nil:
		found.missing = append(found.missing, desc)

		return nil, nil
	case !owned(r):
		return nil, fmt.Errorf("%s, recorded for box %q, is not labelled as the box's: %w",
			desc, st.Name, provider.ErrNotOwned)
	}

	return r, nil
}

// findUnrecorded looks for the box's resources whose IDs were never saved,
// as after a create cut short by a forced exit, which saves no state at all,
// and records each one it finds.
//
// Each is taken only if its labels show it was created for the box: the
// server and firewall, found by name, and the SSH key, found by holding the
// box's public key. A key uploaded by hand holds it too, but codebox did not
// create it, and does not take it over. A server or firewall of the box's
// name that is labelled for another box is noted in res, and left alone.
func (h *hetznerProvider) findUnrecorded(
	ctx context.Context, client *hcloud.Client, req provider.Request, res *boxResources,
) error {
	st, key := req.Box, req.KeyID

	record := func(what, recordKey string, id int64) {
		h.log.Warn("found the box's unrecorded "+what, "name", st.Name, recordKey, id)
		st.EnsureProviderData()
		st.ProviderData[recordKey] = strconv.FormatInt(id, 10)
	}

	if st.ProviderData[KeyServerID] == "" {
		server, _, err := client.Server.GetByName(ctx, st.Name)
		if err != nil {
			return fmt.Errorf("looking up a server named %q: %w", st.Name, err)
		}

		switch {
		case server == nil:
		case provider.OwnedBy(server.Labels, st.Name, key):
			res.server = server
			record("server", KeyServerID, server.ID)
		default:
			res.foreignServer = true
		}
	}

	if st.ProviderData[KeySSHKeyID] == "" && req.SSHPublicKey != "" {
		sshKey, err := sshKeyByFingerprint(ctx, client, req.SSHPublicKey)
		if err != nil {
			return err
		}

		if sshKey != nil && provider.OwnedBy(sshKey.Labels, st.Name, key) {
			res.sshKey = sshKey
			record("SSH key", KeySSHKeyID, sshKey.ID)
		}
	}

	if st.ProviderData[KeyFirewallID] == "" {
		name := boxname.HostPrefix + st.Name

		fw, _, err := client.Firewall.GetByName(ctx, name)
		if err != nil {
			return fmt.Errorf("looking up firewall %s: %w", name, err)
		}

		switch {
		case fw == nil:
		case provider.OwnedBy(fw.Labels, st.Name, key):
			res.firewall = fw
			record("firewall", KeyFirewallID, fw.ID)
		default:
			res.foreignFirewall = true
		}
	}

	return nil
}
