package podman

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/plombardi89/codebox/internal/provider"
)

// boxResources are a box's resources, as captured finds them. A nil field
// is a resource the box does not have.
type boxResources struct {
	container                   *container
	homeVolume, tailscaleVolume *volume
	network                     *network

	// builds are the box's builds (see isBuild).
	builds []*image
}

// labeled are the resources labeled as one box's, as Find and List read
// them.
type labeled struct {
	containers []container
	volumes    []volume
	networks   []network
	images     []image
}

// Find implements provider.Provider: it reads every container, volume and
// network labeled as the box's, and every image in the repository of its
// builds.
func (p *podmanProvider) Find(ctx context.Context, _ provider.Config, name string) (*provider.Box, error) {
	boxes, err := p.listLabeled(ctx, provider.LabelBox+"="+name, resourceNames(name).repository)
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
func (p *podmanProvider) List(ctx context.Context, _ provider.Config) ([]*provider.Box, error) {
	boxes, err := p.listLabeled(ctx, provider.LabelManaged+"=true", repositoryPrefix+"*")
	if err != nil {
		return nil, err
	}

	out := make([]*provider.Box, 0, len(boxes))

	for _, name := range slices.Sorted(maps.Keys(boxes)) {
		b, err := assemble(name, boxes[name])

		switch {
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

// listLabeled reads every container, volume and network labeled label, and
// every image with a name reference matches, and returns them by the box
// they are labeled as, by this codebox or an earlier one.
//
// An image is a box's only in the repository of its builds, as Find lists
// it: one named otherwise has the box's labels because it was made from the
// box's image, as by 'podman commit', or 'podman build' of an image FROM it.
func (p *podmanProvider) listLabeled(ctx context.Context, label, reference string) (map[string]*labeled, error) {
	if err := p.ready(ctx); err != nil {
		return nil, err
	}

	containers, err := p.engine.containers(ctx, label)
	if err != nil {
		return nil, fmt.Errorf("listing containers: %w", err)
	}

	volumes, err := p.engine.volumes(ctx, label)
	if err != nil {
		return nil, fmt.Errorf("listing volumes: %w", err)
	}

	networks, err := p.engine.labeledNetworks(ctx, label)
	if err != nil {
		return nil, fmt.Errorf("listing networks: %w", err)
	}

	images, err := p.engine.images(ctx, reference)
	if err != nil {
		return nil, fmt.Errorf("listing images: %w", err)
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

	for _, c := range containers {
		if g := of(c.labels); g != nil {
			g.containers = append(g.containers, c)
		}
	}

	for _, v := range volumes {
		if g := of(v.labels); g != nil {
			g.volumes = append(g.volumes, v)
		}
	}

	for _, nw := range networks {
		if g := of(nw.labels); g != nil {
			g.networks = append(g.networks, nw)
		}
	}

	for _, img := range images {
		name, ok := provider.BoxOf(img.labels)
		if !ok || !slices.ContainsFunc(img.tags, func(t string) bool {
			return repositoryOf(t) == resourceNames(name).repository
		}) {
			continue
		}

		g := of(img.labels)
		g.images = append(g.images, img)
	}

	return boxes, nil
}

// repositoryOf returns the repository of tag, an image's name: all of it but
// its tag.
func repositoryOf(tag string) string {
	if i := strings.LastIndexByte(tag, ':'); i > strings.LastIndexByte(tag, '/') {
		return tag[:i]
	}

	return tag
}

// isBuild reports whether img is a build of the box name's image: one codebox
// built, labeled as the box's image, and tagged, in the repository of the
// box's builds, with its own ID's first digits (see names.tag).
//
// Labels alone do not tell: an image made from the box's -- a 'podman commit'
// of its container, or one built FROM its image -- has them too, but not
// such a tag. Given one, it would name another image's ID.
func isBuild(img *image, name string) bool {
	return ownedAs(img.labels, name, kindImage) && slices.Contains(img.tags, resourceNames(name).tag(img.id))
}

// assemble returns the box name, whose resources are g, or nil if none of
// them is the box's. Unrecognized labels, two containers, or a container made from
// an image that is not a build of its image, provider.ErrConflict.
//
// What the box was created with is what its container's labels say, or,
// without one, its newest build's, or, without one either, its network's.
// podman does not change the labels of an image, or a network, once it is
// made, so a rebuild with another profile is recorded once it builds the new
// container's image; and a network says what the create that made it was
// made with, which a later one may not have been.
func assemble(name string, g *labeled) (*provider.Box, error) {
	var (
		invalid []string
		network *provider.Network
	)

	note := func(what, ref string, labels map[string]string) {
		n := provider.NetworkOf(labels)
		if provider.Unrecognized(labels, name) || network != nil && *network != n {
			invalid = append(invalid, what+" "+ref)
		}

		network = &n
	}

	for _, c := range g.containers {
		note("container", c.name, c.labels)
	}

	for _, v := range g.volumes {
		note("volume", v.name, v.labels)
	}

	for _, nw := range g.networks {
		note("network", nw.name, nw.labels)
	}

	for _, img := range g.images {
		note("image", shortID(img.id), img.labels)
	}

	if len(invalid) > 0 {
		return nil, fmt.Errorf("box %q: %s: %w", name, strings.Join(invalid, ", "), provider.ErrConflict)
	}

	n := resourceNames(name)

	var (
		containers []container
		builds     []*image
	)

	for _, c := range g.containers {
		if ownedAs(c.labels, name, kindContainer) {
			containers = append(containers, c)
		}
	}

	for i := range g.images {
		if isBuild(&g.images[i], name) {
			builds = append(builds, &g.images[i])
		}
	}

	if len(containers) > 1 {
		described := make([]string, len(containers))
		for i, c := range containers {
			described[i] = fmt.Sprintf("%s (%s)", c.name, shortID(c.id))
		}

		return nil, fmt.Errorf("box %q: containers %s: %w; remove those that are not the box's with 'podman rm'",
			name, strings.Join(described, ", "), provider.ErrConflict)
	}

	b := &provider.Box{Name: name, Provider: Name, Status: provider.StatusIncomplete, Resources: map[string]string{}}

	var settings map[string]string

	// Newest first.
	slices.SortFunc(builds, func(a, b *image) int {
		return cmp.Or(b.created.Compare(a.created), strings.Compare(a.id, b.id))
	})

	if len(builds) > 0 {
		ids := make([]string, len(builds))
		for i, img := range builds {
			ids[i] = img.id
		}

		b.Resources[KeyImages] = strings.Join(ids, " ")
		b.Resources[KeyImage], b.Resources[KeyImageID] = n.tag(builds[0].id), builds[0].id
		settings = builds[0].labels
	}

	for _, v := range g.volumes {
		if settings == nil && ownedAs(v.labels, name, kindVolume) {
			settings = v.labels
		}

		switch {
		case !ownedAs(v.labels, name, kindVolume):
		case v.name == n.homeVolume:
			b.Resources[KeyHomeVolume] = v.name
		case v.name == n.tailscaleVolume:
			b.Resources[KeyTailscaleVolume] = v.name
		}
	}

	for _, nw := range g.networks {
		if nw.name == n.network && ownedAs(nw.labels, name, kindNetwork) {
			b.Resources[KeyNetwork] = nw.name

			// A create cut short before its first build leaves the box with
			// no build, and its network, which that create made first.
			if settings == nil {
				settings = nw.labels
			}
		}
	}

	if len(containers) == 1 {
		c := containers[0]

		if !slices.ContainsFunc(builds, func(img *image) bool { return img.id == c.image }) {
			return nil, fmt.Errorf("box %q: container %s, labeled as the box's, is made from image %s, which is "+
				"not a build codebox made of the box's image: %w; whether it is the box's is not for codebox to "+
				"say: remove it with 'podman rm' if it is not", name, c.name, shortID(c.image), provider.ErrConflict)
		}

		b.Resources[KeyContainerID] = c.id
		b.Resources[KeyImage], b.Resources[KeyImageID] = n.tag(c.image), c.image
		b.VMID, b.Status = c.id, statusOf(&c)
		settings = c.labels
	}

	if len(b.Resources) == 0 {
		return nil, nil
	}

	b.Image = b.Resources[KeyImage]
	b.Profile = settings[provider.LabelProfile]
	b.Instance = settings[provider.LabelProvider]
	b.Network = provider.NetworkOf(settings)

	return b, nil
}

// statusOf returns the status of the box whose container is c.
func statusOf(c *container) string {
	switch {
	case c.running():
		return provider.StatusUp
	case c.stopped():
		return provider.StatusDown
	default:
		return c.status
	}
}

// notOwned reports what, a resource Find found for the box name, as no longer
// its own, as why says.
func notOwned(what, name, why string) error {
	return fmt.Errorf("%s, found for box %q, %s: %w", what, name, why, provider.ErrNotOwned)
}

// captured looks up the resources Find found for the box: its container by
// its ID, which podman never reuses, its volumes and network by their names,
// and its builds by their IDs. Every operation calls it before it acts on
// any of them, and acts on nothing else. One that is gone since is nil, and
// one no longer labeled as the box's -- or, for a build, tagged as one -- is
// refused (provider.ErrNotOwned).
//
// A volume or network found by its name is taken for the one Find found:
// podman keeps their names unique, and the box's lock, which is
// machine-wide, keeps any other codebox command from removing it, and making
// another of its name, in between. Only something besides codebox could --
// podman, run by hand, making one labeled as the box's -- and that one would
// be taken for the box's.
func (p *podmanProvider) captured(ctx context.Context, box *provider.Box) (*boxResources, error) {
	if err := p.ready(ctx); err != nil {
		return nil, err
	}

	res := &boxResources{}

	if id := box.Resources[KeyContainerID]; id != "" {
		c, err := p.engine.container(ctx, id)

		switch {
		case err != nil:
			return nil, fmt.Errorf("looking up container %s: %w", id, err)
		case c == nil || c.id != id:
		case !ownedAs(c.labels, box.Name, kindContainer):
			return nil, notOwned("container "+c.name, box.Name, "is no longer labeled as the box's")
		default:
			res.container = c
		}
	}

	for _, v := range []struct {
		key string
		dst **volume
	}{{KeyHomeVolume, &res.homeVolume}, {KeyTailscaleVolume, &res.tailscaleVolume}} {
		name := box.Resources[v.key]
		if name == "" {
			continue
		}

		vol, err := p.engine.volume(ctx, name)

		switch {
		case err != nil:
			return nil, fmt.Errorf("looking up volume %s: %w", name, err)
		case vol == nil:
		case !ownedAs(vol.labels, box.Name, kindVolume):
			return nil, notOwned("volume "+name, box.Name, "is no longer labeled as the box's")
		default:
			*v.dst = vol
		}
	}

	if name := box.Resources[KeyNetwork]; name != "" {
		nw, err := p.engine.network(ctx, name)

		switch {
		case err != nil:
			return nil, fmt.Errorf("looking up network %s: %w", name, err)
		case nw == nil:
		case !ownedAs(nw.labels, box.Name, kindNetwork):
			return nil, notOwned("network "+name, box.Name, "is no longer labeled as the box's")
		default:
			res.network = nw
		}
	}

	for _, id := range strings.Fields(box.Resources[KeyImages]) {
		img, err := p.engine.image(ctx, id)

		switch {
		case err != nil:
			return nil, fmt.Errorf("looking up image %s: %w", id, err)
		case img == nil || img.id != id:
		case !isBuild(img, box.Name):
			return nil, notOwned("image "+id, box.Name, "is no longer labeled and tagged as a build of the box's image")
		default:
			res.builds = append(res.builds, img)
		}
	}

	return res, nil
}

// nameTaken reports what, a resource with a name, ref, that the box name's
// create needs, and that is not among what Find found of the box. One
// labeled as the box's, ours, was made since, as by another codebox command
// creating the box at the same time, and is provider.ErrConflict; any other
// is someone else's, and provider.ErrForeign.
func nameTaken(what, ref, name string, ours bool) error {
	if ours {
		return fmt.Errorf("%s %s, labeled as box %q's, was created since the box was looked up, as by another "+
			"codebox command creating it too: %w; run the command again", what, ref, name, provider.ErrConflict)
	}

	return fmt.Errorf("%s %s already exists in podman here and is not box %q's: %w; it may be another codebox's "+
		"box of the same name, as of another user's on this machine's podman: choose another name, or remove it "+
		"with podman if it is unused", what, ref, name, provider.ErrForeign)
}

// checkNames refuses to create the box's container, and whatever else of the
// box res lacks, if another resource has a name one of them needs: names are
// unique on the machine, and such a resource would make the create fail
// partway (see nameTaken).
func (p *podmanProvider) checkNames(ctx context.Context, name string, res *boxResources) error {
	n := resourceNames(name)

	c, err := p.engine.container(ctx, n.container)
	if err != nil {
		return fmt.Errorf("looking up container %s: %w", n.container, err)
	}

	if c != nil && (res.container == nil || c.id != res.container.id) {
		return nameTaken("container", n.container, name, ownedAs(c.labels, name, kindContainer))
	}

	for _, v := range []struct {
		name string
		have *volume
	}{{n.homeVolume, res.homeVolume}, {n.tailscaleVolume, res.tailscaleVolume}} {
		if v.have != nil {
			continue
		}

		vol, err := p.engine.volume(ctx, v.name)
		if err != nil {
			return fmt.Errorf("looking up volume %s: %w", v.name, err)
		}

		if vol != nil {
			return nameTaken("volume", v.name, name, ownedAs(vol.labels, name, kindVolume))
		}
	}

	if res.network != nil {
		return nil
	}

	nw, err := p.engine.network(ctx, n.network)
	if err != nil {
		return fmt.Errorf("looking up network %s: %w", n.network, err)
	}

	if nw != nil {
		return nameTaken("network", n.network, name, ownedAs(nw.labels, name, kindNetwork))
	}

	return nil
}
