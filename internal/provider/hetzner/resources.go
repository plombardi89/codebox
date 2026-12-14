package hetzner

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
)

// boxResources are a box's resources, as captured finds them. A nil field
// is a resource the box does not have.
type boxResources struct {
	server   *hcloud.Server
	sshKey   *hcloud.SSHKey
	firewall *hcloud.Firewall
}

// labeled are the resources labeled as one box's, as Find and List read
// them.
type labeled struct {
	servers   []*hcloud.Server
	sshKeys   []*hcloud.SSHKey
	firewalls []*hcloud.Firewall
}

// Find implements provider.Provider: it reads every server, SSH key and
// firewall labeled as the box's, on every page.
func (h *hetznerProvider) Find(ctx context.Context, _ provider.Config, name string) (*provider.Box, error) {
	client, err := h.newClient()
	if err != nil {
		return nil, err
	}

	boxes, err := listLabeled(ctx, client,
		provider.LabelManaged+"=true,"+provider.LabelBox+"="+name)
	if err != nil {
		return nil, err
	}

	g, ok := boxes[name]
	if !ok {
		return nil, nil
	}

	return assemble(name, g)
}

// List implements provider.Provider.
func (h *hetznerProvider) List(ctx context.Context, _ provider.Config) ([]*provider.Box, error) {
	client, err := h.newClient()
	if err != nil {
		return nil, err
	}

	boxes, err := listLabeled(ctx, client, provider.LabelManaged+"=true")
	if err != nil {
		return nil, err
	}

	out := make([]*provider.Box, 0, len(boxes))

	for _, name := range slices.Sorted(maps.Keys(boxes)) {
		b, err := assemble(name, boxes[name])

		switch {
		case errors.Is(err, provider.ErrLegacy):
			b = &provider.Box{Name: name, Provider: Name, Status: provider.StatusLegacy}
		case errors.Is(err, provider.ErrConflict):
			b = &provider.Box{Name: name, Provider: Name, Status: provider.StatusConflict}
		case err != nil:
			return nil, err
		}

		out = append(out, b)
	}

	return out, nil
}

// listLabeled reads every server, SSH key and firewall selector selects,
// and returns them by the box they are labeled as, by this codebox or an
// earlier one.
func listLabeled(ctx context.Context, client *hcloud.Client, selector string) (map[string]*labeled, error) {
	opts := hcloud.ListOpts{LabelSelector: selector}

	servers, err := client.Server.AllWithOpts(ctx, hcloud.ServerListOpts{ListOpts: opts})
	if err != nil {
		return nil, fmt.Errorf("listing servers: %w", err)
	}

	sshKeys, err := client.SSHKey.AllWithOpts(ctx, hcloud.SSHKeyListOpts{ListOpts: opts})
	if err != nil {
		return nil, fmt.Errorf("listing SSH keys: %w", err)
	}

	firewalls, err := client.Firewall.AllWithOpts(ctx, hcloud.FirewallListOpts{ListOpts: opts})
	if err != nil {
		return nil, fmt.Errorf("listing firewalls: %w", err)
	}

	boxes := map[string]*labeled{}

	of := func(labels map[string]string) *labeled {
		name, ok := provider.BoxOf(labels)
		if !ok {
			return nil
		}

		if boxes[name] == nil {
			boxes[name] = &labeled{}
		}

		return boxes[name]
	}

	for _, s := range servers {
		if g := of(s.Labels); g != nil {
			g.servers = append(g.servers, s)
		}
	}

	for _, k := range sshKeys {
		if g := of(k.Labels); g != nil {
			g.sshKeys = append(g.sshKeys, k)
		}
	}

	for _, fw := range firewalls {
		if g := of(fw.Labels); g != nil {
			g.firewalls = append(g.firewalls, fw)
		}
	}

	return boxes, nil
}

// assemble returns the box name, whose resources are g. A box with a
// resource an earlier codebox labeled is ErrLegacy, and one with two
// resources of a kind ErrConflict.
func assemble(name string, g *labeled) (*provider.Box, error) {
	var legacy, conflicts []string

	check := func(kind string, labels []map[string]string, names []string) {
		for i, l := range labels {
			if provider.IsLegacy(l, name) {
				legacy = append(legacy, kind+" "+names[i])
			}
		}

		if len(labels) > 1 {
			conflicts = append(conflicts, kind+"s "+strings.Join(names, ", "))
		}
	}

	check("server", labelsOf(g.servers, func(s *hcloud.Server) map[string]string { return s.Labels }),
		namesOf(g.servers, func(s *hcloud.Server) (string, int64) { return s.Name, s.ID }))
	check("SSH key", labelsOf(g.sshKeys, func(k *hcloud.SSHKey) map[string]string { return k.Labels }),
		namesOf(g.sshKeys, func(k *hcloud.SSHKey) (string, int64) { return k.Name, k.ID }))
	check("firewall", labelsOf(g.firewalls, func(fw *hcloud.Firewall) map[string]string { return fw.Labels }),
		namesOf(g.firewalls, func(fw *hcloud.Firewall) (string, int64) { return fw.Name, fw.ID }))

	if len(legacy) > 0 {
		return nil, fmt.Errorf("box %q: %s: %w; delete it with that release, or in the Hetzner console",
			name, strings.Join(legacy, ", "), provider.ErrLegacy)
	}

	if len(conflicts) > 0 {
		return nil, fmt.Errorf("box %q: %s: %w; delete the ones that are not the box's in the Hetzner console",
			name, strings.Join(conflicts, "; "), provider.ErrConflict)
	}

	b := &provider.Box{Name: name, Provider: Name, Status: provider.StatusIncomplete, Resources: map[string]string{}}

	// What the box was created with, as its server says, or, without one,
	// as what survives of it does.
	var settings map[string]string

	if len(g.sshKeys) == 1 {
		b.Resources[KeySSHKeyID] = strconv.FormatInt(g.sshKeys[0].ID, 10)
		settings = g.sshKeys[0].Labels
	}

	if len(g.firewalls) == 1 {
		b.Resources[KeyFirewallID] = strconv.FormatInt(g.firewalls[0].ID, 10)
		settings = g.firewalls[0].Labels
	}

	if len(g.servers) == 1 {
		s := g.servers[0]
		b.Resources[KeyServerID] = strconv.FormatInt(s.ID, 10)
		b.VMID = vmID(s)
		b.Status = statusOf(s)
		settings = s.Labels

		if s.Image != nil {
			b.Image = s.Image.Name
		}
	}

	b.Profile = settings[provider.LabelProfile]

	for key, label := range settingLabels {
		if v := settings[label]; v != "" {
			b.Resources[key] = v
		}
	}

	return b, nil
}

func labelsOf[T any](items []T, labels func(T) map[string]string) []map[string]string {
	out := make([]map[string]string, len(items))
	for i, item := range items {
		out[i] = labels(item)
	}

	return out
}

func namesOf[T any](items []T, name func(T) (string, int64)) []string {
	out := make([]string, len(items))

	for i, item := range items {
		n, id := name(item)
		out[i] = fmt.Sprintf("%s (%d)", n, id)
	}

	return out
}

// statusOf returns the status of the box whose server is s.
func statusOf(s *hcloud.Server) string {
	switch s.Status {
	case hcloud.ServerStatusRunning:
		return provider.StatusUp
	case hcloud.ServerStatusOff:
		return provider.StatusDown
	default:
		return string(s.Status)
	}
}

// capturedID returns the ID of the resource Find found under key, or 0 if
// it found none.
func capturedID(box *provider.Box, key string) (int64, error) {
	raw := box.Resources[key]
	if raw == "" {
		return 0, nil
	}

	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parsing %s %q: %w", key, raw, err)
	}

	return id, nil
}

// captured fetches the resources Find found for the box, by their IDs. Every
// operation calls it before it acts on any of them, and acts on nothing
// else: Hetzner never reuses an ID, so one found is the resource Find found.
// One that is gone since is nil, and one no longer labeled as the box's is
// refused (provider.ErrNotOwned).
func captured(ctx context.Context, client *hcloud.Client, box *provider.Box) (*boxResources, error) {
	res := &boxResources{}

	var err error

	owned := func(labels map[string]string) bool { return provider.OwnedBy(labels, box.Name) }

	if res.server, err = fetch(ctx, box, KeyServerID, "server", client.Server.GetByID,
		func(s *hcloud.Server) bool { return owned(s.Labels) }); err != nil {
		return nil, err
	}

	if res.sshKey, err = fetch(ctx, box, KeySSHKeyID, "SSH key", client.SSHKey.GetByID,
		func(k *hcloud.SSHKey) bool { return owned(k.Labels) }); err != nil {
		return nil, err
	}

	if res.firewall, err = fetch(ctx, box, KeyFirewallID, "firewall", client.Firewall.GetByID,
		func(fw *hcloud.Firewall) bool { return owned(fw.Labels) }); err != nil {
		return nil, err
	}

	return res, nil
}

// fetch fetches the resource Find found under key with get, and checks with
// owned that it is still the box's. It returns nil if Find found none, or
// the one it found is gone.
func fetch[T any](
	ctx context.Context, box *provider.Box, key, what string,
	get func(context.Context, int64) (*T, *hcloud.Response, error), owned func(*T) bool,
) (*T, error) {
	id, err := capturedID(box, key)
	if err != nil || id == 0 {
		return nil, err
	}

	r, _, err := get(ctx, id)

	switch {
	case err != nil:
		return nil, fmt.Errorf("looking up %s %d: %w", what, id, err)
	case r == nil:
		return nil, nil
	case !owned(r):
		return nil, fmt.Errorf("%s %d of box %q is no longer labeled as the box's: %w", what, id, box.Name,
			provider.ErrNotOwned)
	}

	return r, nil
}

// checkNames refuses to create the box's server, and whatever else of the
// box res lacks, if another resource has a name one of them needs. Names
// are unique per project: such a resource would make the create fail
// partway. One not labeled as the box's is someone else's, and is
// provider.ErrForeign; one labeled as the box's that Find did not find was
// made since, as by another machine creating the box at the same time, and
// is provider.ErrConflict.
func checkNames(ctx context.Context, client *hcloud.Client, name string, res *boxResources) error {
	prefixed := boxname.HostPrefix + name

	type taken struct {
		what, name string
		labels     map[string]string
	}

	var found []taken

	server, _, err := client.Server.GetByName(ctx, name)
	if err != nil {
		return fmt.Errorf("looking up a server named %q: %w", name, err)
	}

	if server != nil && (res.server == nil || server.ID != res.server.ID) {
		found = append(found, taken{"server", name, server.Labels})
	}

	if res.sshKey == nil {
		key, _, err := client.SSHKey.GetByName(ctx, prefixed)
		if err != nil {
			return fmt.Errorf("looking up an SSH key named %q: %w", prefixed, err)
		}

		if key != nil {
			found = append(found, taken{"SSH key", prefixed, key.Labels})
		}
	}

	if res.firewall == nil {
		fw, _, err := client.Firewall.GetByName(ctx, prefixed)
		if err != nil {
			return fmt.Errorf("looking up a firewall named %q: %w", prefixed, err)
		}

		if fw != nil {
			found = append(found, taken{"firewall", prefixed, fw.Labels})
		}
	}

	if len(found) == 0 {
		return nil
	}

	if t := found[0]; provider.OwnedBy(t.labels, name) {
		return fmt.Errorf("a %s named %q, labeled as box %q's, was created since the box was looked up, as "+
			"by another machine creating it too: %w; run the command again", t.what, t.name, name,
			provider.ErrConflict)
	}

	return fmt.Errorf("a %s named %q already exists in this Hetzner project and is not box %q's: %w; it may "+
		"be another codebox's box of the same name: choose another name, or delete it in the Hetzner console "+
		"if it is unused", found[0].what, found[0].name, name, provider.ErrForeign)
}

// relabel gives the box's SSH key and firewall, in res, labels, if they do
// not have them already, so that what survives of the box says what it is to
// be created with. Labels that are not codebox's, which someone else gave
// them, are kept.
func relabel(ctx context.Context, client *hcloud.Client, res *boxResources, labels map[string]string) error {
	if k := res.sshKey; k != nil {
		if want := mergeLabels(k.Labels, labels); !maps.Equal(k.Labels, want) {
			updated, _, err := client.SSHKey.Update(ctx, k, hcloud.SSHKeyUpdateOpts{Labels: want})
			if err != nil {
				return fmt.Errorf("labeling SSH key %s: %w", k.Name, err)
			}

			res.sshKey = updated
		}
	}

	if fw := res.firewall; fw != nil {
		if want := mergeLabels(fw.Labels, labels); !maps.Equal(fw.Labels, want) {
			updated, _, err := client.Firewall.Update(ctx, fw, hcloud.FirewallUpdateOpts{Labels: want})
			if err != nil {
				return fmt.Errorf("labeling firewall %s: %w", fw.Name, err)
			}

			res.firewall = updated
		}
	}

	return nil
}

// mergeLabels returns have, with codebox's labels replaced by labels: those
// whose keys start codebox's prefix are codebox's, and the rest someone
// else's.
func mergeLabels(have, labels map[string]string) map[string]string {
	out := maps.Clone(labels)

	for k, v := range have {
		if !strings.HasPrefix(k, boxname.HostPrefix) {
			out[k] = v
		}
	}

	return out
}
