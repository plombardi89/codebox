package podman

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// fakeEngine is an in-memory podman, as strict as podman is about what it
// refuses: a name that is taken, a volume or an image still in use.
type fakeEngine struct {
	mu sync.Mutex

	ctrs map[string]*container // by ID
	vols map[string]*volume    // by name
	imgs map[string]*image     // by ID
	nets map[string]*network   // by name

	// uses are the volumes and image each container uses, by its ID.
	uses map[string]containerSpec

	// joined are the containers on the tailnet, by ID: those the join script
	// ran in, and that have not logged out since. states are what Tailscale
	// in a container reports besides Running or NeedsLogin, by its ID.
	joined map[string]bool
	states map[string]string

	nextID  int
	writes  int
	onWrite func()

	// how is how the engine runs containers, and caps the capabilities a
	// container is given, but for those its spec drops.
	how   engineInfo
	caps  []string
	conns []connection

	// builds are the Containerfiles built, and execs the commands run in
	// containers, with what they were given on standard input.
	builds []string
	execs  []fakeExec

	// built is the Containerfile each image was built from, by its ID, and
	// clock when the last one was.
	built map[string]string
	clock time.Time

	// reuseBuilds has a build of what an image was built from, with its
	// labels, make that image again, as podman's cache does.
	reuseBuilds bool

	// afterBuild, if set, is called with the ID of each image built.
	afterBuild func(id string)

	// fail makes the method it names fail with its error, and execOutput
	// is what a failing exec reports.
	fail       map[string]error
	execOutput string

	// parentsKept has removeImage remove the image, and fail to remove an
	// image it was built from, as podman does when a container a build
	// left holds one.
	parentsKept bool
}

type fakeExec struct {
	id    string
	args  []string
	stdin string
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{
		ctrs:   map[string]*container{},
		vols:   map[string]*volume{},
		imgs:   map[string]*image{},
		nets:   map[string]*network{},
		uses:   map[string]containerSpec{},
		joined: map[string]bool{},
		states: map[string]string{},
		built:  map[string]string{},
		fail:   map[string]error{},
		how:    engineInfo{rootless: true},
		clock:  time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		caps: []string{
			"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_NET_BIND_SERVICE",
			"CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT",
		},
	}
}

var errFake = errors.New("fake podman failure")

// write counts a change, calling onWrite first, outside the lock, and
// returns the failure set for op, if any. The caller then takes the lock.
func (f *fakeEngine) write(op string) error {
	f.mu.Lock()
	fn := f.onWrite
	f.mu.Unlock()

	if fn != nil {
		fn()
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.writes++

	return f.fail[op]
}

// newID returns a new ID of a container's or image's, of 64 hex digits, as
// podman's are.
func (f *fakeEngine) newID(kind string) string {
	f.nextID++
	sum := sha256.Sum256(fmt.Appendf(nil, "%s %d", kind, f.nextID))

	return hex.EncodeToString(sum[:])
}

// hasLabel reports whether labels have label, a "key=value" pair.
func hasLabel(labels map[string]string, label string) bool {
	k, v, _ := strings.Cut(label, "=")
	value, ok := labels[k]

	return ok && value == v
}

func cloneContainer(c *container) *container {
	cp := *c
	cp.labels = maps.Clone(c.labels)
	cp.networks = slices.Clone(c.networks)
	cp.caps = slices.Clone(c.caps)
	cp.mounts = slices.Clone(c.mounts)

	return &cp
}

func cloneImage(img *image) *image {
	cp := *img
	cp.labels = maps.Clone(img.labels)
	cp.tags = slices.Clone(img.tags)

	return &cp
}

func (f *fakeEngine) containerLocked(ref string) *container {
	if c, ok := f.ctrs[ref]; ok {
		return c
	}

	for _, c := range f.ctrs {
		if c.name == ref {
			return c
		}
	}

	return nil
}

func (f *fakeEngine) container(_ context.Context, ref string) (*container, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.fail["container"]; err != nil {
		return nil, err
	}

	if c := f.containerLocked(ref); c != nil {
		return cloneContainer(c), nil
	}

	return nil, nil
}

func (f *fakeEngine) containers(_ context.Context, label string) ([]container, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var all []container

	for _, c := range f.ctrs {
		if hasLabel(c.labels, label) {
			all = append(all, *cloneContainer(c))
		}
	}

	return all, f.fail["containers"]
}

func (f *fakeEngine) volume(_ context.Context, name string) (*volume, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.fail["volume"]; err != nil {
		return nil, err
	}

	if v, ok := f.vols[name]; ok {
		return &volume{name: v.name, labels: maps.Clone(v.labels)}, nil
	}

	return nil, nil
}

func (f *fakeEngine) volumes(_ context.Context, label string) ([]volume, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var all []volume

	for _, v := range f.vols {
		if hasLabel(v.labels, label) {
			all = append(all, volume{name: v.name, labels: maps.Clone(v.labels)})
		}
	}

	return all, f.fail["volumes"]
}

func cloneNetwork(n *network) *network {
	cp := *n
	cp.labels = maps.Clone(n.labels)
	cp.routes = slices.Clone(n.routes)

	return &cp
}

func (f *fakeEngine) network(_ context.Context, name string) (*network, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.fail["network"]; err != nil {
		return nil, err
	}

	if n, ok := f.nets[name]; ok {
		return cloneNetwork(n), nil
	}

	return nil, nil
}

func (f *fakeEngine) labeledNetworks(_ context.Context, label string) ([]network, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var all []network

	for _, n := range f.nets {
		if hasLabel(n.labels, label) {
			all = append(all, network{name: n.name, labels: maps.Clone(n.labels)})
		}
	}

	return all, f.fail["labeledNetworks"]
}

func (f *fakeEngine) info(context.Context) (engineInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.how, f.fail["info"]
}

func (f *fakeEngine) connections(context.Context) ([]connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.conns), f.fail["connections"]
}

func (f *fakeEngine) networks(context.Context) ([]network, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var all []network

	for _, n := range f.nets {
		all = append(all, network{name: n.name, subnet: n.subnet})
	}

	return all, f.fail["networks"]
}

// createNetwork creates the network as podman does, reporting the range it
// gives addresses from as podman does.
func (f *fakeEngine) createNetwork(_ context.Context, spec network) error {
	if err := f.write("createNetwork"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.nets[spec.name]; ok {
		return fmt.Errorf("network name %s already used", spec.name)
	}

	for _, n := range f.nets {
		if n.subnet == spec.subnet {
			return fmt.Errorf("subnet %s is already used on the host or by another config", spec.subnet)
		}
	}

	// podman reports the range as from the gateway to the range's last
	// address.
	n := cloneNetwork(&spec)
	ipRange := netip.MustParsePrefix(spec.ipRange)
	last := ipRange.Addr().As4()
	last[3] |= byte(1<<(32-ipRange.Bits()) - 1)
	n.leaseStart, n.leaseEnd = spec.gateway, netip.AddrFrom4(last).String()
	n.ipRange = ""

	f.nets[spec.name] = n

	return nil
}

func (f *fakeEngine) removeNetwork(_ context.Context, name string) error {
	if err := f.write("removeNetwork"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	for id, spec := range f.uses {
		if spec.network == name {
			return fmt.Errorf("network %s is being used by container %s", name, id)
		}
	}

	delete(f.nets, name)

	return nil
}

func (f *fakeEngine) imageLocked(ref string) *image {
	if img, ok := f.imgs[ref]; ok {
		return img
	}

	for _, img := range f.imgs {
		if slices.Contains(img.tags, ref) {
			return img
		}
	}

	return nil
}

func (f *fakeEngine) image(_ context.Context, ref string) (*image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.fail["image"]; err != nil {
		return nil, err
	}

	if img := f.imageLocked(ref); img != nil {
		cp := cloneImage(img)
		cp.created = time.Time{} // 'podman image inspect' is not asked when.

		return cp, nil
	}

	return nil, nil
}

// matchesReference reports whether pattern matches name, an image's, as
// podman's reference filter does: name as it is, or its repository.
func matchesReference(pattern, name string) bool {
	for _, candidate := range []string{name, repositoryOf(name)} {
		if ok, _ := path.Match(pattern, candidate); ok {
			return true
		}
	}

	return false
}

func (f *fakeEngine) images(_ context.Context, reference string) ([]image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var all []image

	for _, img := range f.imgs {
		if slices.ContainsFunc(img.tags, func(t string) bool { return matchesReference(reference, t) }) {
			all = append(all, *cloneImage(img))
		}
	}

	return all, f.fail["images"]
}

func (f *fakeEngine) build(_ context.Context, labels map[string]string, containerfile string) (string, error) {
	if err := f.write("build"); err != nil {
		return "", err
	}

	f.mu.Lock()

	f.builds = append(f.builds, containerfile)

	var id string

	for _, img := range f.imgs {
		if f.reuseBuilds && f.built[img.id] == containerfile && maps.Equal(img.labels, labels) {
			id = img.id
		}
	}

	if id == "" {
		id = f.newID("image")
		f.clock = f.clock.Add(time.Second)
		f.imgs[id] = &image{id: id, labels: maps.Clone(labels), created: f.clock}
		f.built[id] = containerfile
	}

	fn := f.afterBuild
	f.mu.Unlock()

	if fn != nil {
		fn(id)
	}

	return id, nil
}

// tag tags the image, and, as podman does, takes the tag from any other.
func (f *fakeEngine) tag(_ context.Context, id, tag string) error {
	if err := f.write("tag"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	img := f.imageLocked(id)
	if img == nil {
		return fmt.Errorf("%s: image not known", id)
	}

	for _, other := range f.imgs {
		other.tags = slices.DeleteFunc(other.tags, func(t string) bool { return t == tag })
	}

	img.tags = append(img.tags, tag)

	return nil
}

// untag takes tag from the image id, as podman does, refusing one the image
// does not have.
func (f *fakeEngine) untag(_ context.Context, id, tag string) error {
	if err := f.write("untag"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	img := f.imageLocked(id)

	switch {
	case img == nil:
		return fmt.Errorf("%s: image not known", id)
	case !slices.Contains(img.tags, tag):
		return fmt.Errorf("%s: tag not known", tag)
	}

	img.tags = slices.DeleteFunc(img.tags, func(t string) bool { return t == tag })

	return nil
}

func (f *fakeEngine) createVolume(_ context.Context, name string, labels map[string]string) error {
	if err := f.write("createVolume"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.vols[name]; ok {
		return fmt.Errorf("volume with name %s already exists", name)
	}

	f.vols[name] = &volume{name: name, labels: maps.Clone(labels)}

	return nil
}

func (f *fakeEngine) createContainer(_ context.Context, spec containerSpec) (string, error) {
	if err := f.write("createContainer"); err != nil {
		return "", err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	return f.createContainerLocked(spec)
}

// createContainerLocked creates the container spec describes, as podman
// does. f.mu must be held.
func (f *fakeEngine) createContainerLocked(spec containerSpec) (string, error) {
	if f.containerLocked(spec.name) != nil {
		return "", fmt.Errorf("the container name %q is already in use", spec.name)
	}

	img := f.imageLocked(spec.image)
	if img == nil {
		return "", fmt.Errorf("image %s not known", spec.image)
	}

	// As podman does, a volume that does not exist is made, unlabeled.
	for _, m := range spec.mounts {
		if _, ok := f.vols[m.volume]; !ok {
			f.vols[m.volume] = &volume{name: m.volume}
		}
	}

	if _, ok := f.nets[spec.network]; spec.network != "" && !ok {
		return "", fmt.Errorf("unable to find network with name or ID %s", spec.network)
	}

	// A container has its image's labels, and its own over them, and is on
	// podman's default network unless it is given another.
	labels := maps.Clone(img.labels)
	if labels == nil {
		labels = map[string]string{}
	}

	maps.Copy(labels, spec.labels)

	id := f.newID("container")
	f.ctrs[id] = &container{
		id: id, name: spec.name, status: "created", labels: labels, networks: []string{cmp.Or(spec.network, "podman")},
		image: img.id, mounts: slices.Clone(spec.mounts),
		caps: slices.DeleteFunc(slices.Clone(f.caps), func(c string) bool {
			return slices.Contains(spec.capDrop, strings.TrimPrefix(c, "CAP_"))
		}),
	}

	spec.image = img.id
	f.uses[id] = spec

	return id, nil
}

// setStatus counts op, a change, and sets the container's status, unless it
// is one refused says op cannot be made from.
func (f *fakeEngine) setStatus(op, id, status string, refused ...string) error {
	if err := f.write(op); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	c, ok := f.ctrs[id]
	if !ok {
		return fmt.Errorf("no container with name or ID %q found", id)
	}

	if slices.Contains(refused, c.status) {
		return fmt.Errorf("container %s is %s: container state improper", id, c.status)
	}

	c.status = status

	return nil
}

// As podman does, a paused container is neither started nor stopped.
func (f *fakeEngine) start(_ context.Context, id string) error {
	return f.setStatus("start", id, "running", "paused")
}

func (f *fakeEngine) stop(_ context.Context, id string) error {
	return f.setStatus("stop", id, "exited", "paused")
}

func (f *fakeEngine) unpause(_ context.Context, id string) error {
	return f.setStatus("unpause", id, "running", "created", "exited")
}

func (f *fakeEngine) volumeUsers(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var users []string

	for id, spec := range f.uses {
		if slices.ContainsFunc(spec.mounts, func(m mount) bool { return m.volume == name }) {
			users = append(users, id)
		}
	}

	return users, f.fail["volumeUsers"]
}

func (f *fakeEngine) exec(_ context.Context, id string, stdin io.Reader, args ...string) ([]byte, error) {
	var in []byte

	if stdin != nil {
		var err error
		if in, err = io.ReadAll(stdin); err != nil {
			return nil, err
		}
	}

	failed := f.write("exec")

	f.mu.Lock()
	defer f.mu.Unlock()

	f.execs = append(f.execs, fakeExec{id: id, args: args, stdin: string(in)})

	if c, ok := f.ctrs[id]; !ok || !c.running() {
		return nil, fmt.Errorf("container %s is not running", id)
	}

	if failed != nil {
		return []byte(f.execOutput), failed
	}

	switch {
	case len(args) > 2 && args[2] == joinScript:
		f.joined[id] = true
	case slices.Equal(args, []string{"tailscale", "logout"}):
		delete(f.joined, id)
	}

	return nil, nil
}

func (f *fakeEngine) loginState(_ context.Context, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.fail["loginState"]; err != nil {
		return "", err
	}

	if c, ok := f.ctrs[id]; !ok || !c.running() {
		return "", fmt.Errorf("container %s is not running", id)
	}

	switch {
	case f.states[id] != "":
		return f.states[id], nil
	case f.joined[id]:
		return "Running", nil
	default:
		return "NeedsLogin", nil
	}
}

func (f *fakeEngine) removeContainer(_ context.Context, id string) error {
	if err := f.write("removeContainer"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.ctrs[id]; !ok {
		return fmt.Errorf("no container with ID %s", id)
	}

	delete(f.ctrs, id)
	delete(f.uses, id)

	return nil
}

func (f *fakeEngine) removeVolume(_ context.Context, name string) error {
	if err := f.write("removeVolume"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	for id, spec := range f.uses {
		for _, m := range spec.mounts {
			if m.volume == name {
				return fmt.Errorf("volume %s is being used by container %s", name, id)
			}
		}
	}

	delete(f.vols, name)

	return nil
}

// removeImage removes the image as podman does: one named by a tag, which
// has others, is untagged, and one named by its ID that has more than one
// tag, or that a container uses, is refused.
func (f *fakeEngine) removeImage(_ context.Context, ref string) error {
	if err := f.write("removeImage"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	img := f.imageLocked(ref)

	switch {
	case img == nil:
		return fmt.Errorf("image %s not known", ref)
	case ref != img.id && len(img.tags) > 1:
		img.tags = slices.DeleteFunc(img.tags, func(t string) bool { return t == ref })

		return nil
	case ref == img.id && len(img.tags) > 1:
		return fmt.Errorf("unable to delete image %s by ID with more than one tag (%v): please force removal", ref,
			img.tags)
	}

	for id, spec := range f.uses {
		if spec.image == img.id {
			return fmt.Errorf("image %s is in use by container %s", ref, id)
		}
	}

	delete(f.imgs, img.id)

	if f.parentsKept {
		return fmt.Errorf("%w: image used by 39973d52be6e", errImageParentsKept)
	}

	return nil
}

// writeCount returns how many changes the engine has been asked for.
func (f *fakeEngine) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.writes
}
