package podman

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// fakeEngine is an in-memory podman, as strict as podman is about what it
// refuses: a name that is taken, a volume or an image still in use.
type fakeEngine struct {
	mu sync.Mutex

	containers map[string]*container // by ID
	volumes    map[string]*volume    // by name
	images     map[string]*fakeImage // by ID
	nets       map[string]*network   // by name

	// mounts are the volumes and image each container uses, by its ID.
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

	// fail makes the method it names fail with its error, and execOutput
	// is what a failing exec reports.
	fail       map[string]error
	execOutput string

	// parentsKept has removeImage remove the image, and fail to remove an
	// image it was built from, as podman does when a container a build
	// left holds one.
	parentsKept bool
}

type fakeImage struct {
	image

	tags []string
}

type fakeExec struct {
	id    string
	args  []string
	stdin string
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{
		containers: map[string]*container{},
		volumes:    map[string]*volume{},
		images:     map[string]*fakeImage{},
		nets:       map[string]*network{},
		uses:       map[string]containerSpec{},
		joined:     map[string]bool{},
		states:     map[string]string{},
		fail:       map[string]error{},
		how:        engineInfo{rootless: true},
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

func (f *fakeEngine) newID(prefix string) string {
	f.nextID++

	return fmt.Sprintf("%s%063d", prefix, f.nextID)
}

func cloneContainer(c *container) *container {
	cp := *c
	cp.labels = maps.Clone(c.labels)

	return &cp
}

func (f *fakeEngine) containerLocked(ref string) *container {
	if c, ok := f.containers[ref]; ok {
		return c
	}

	for _, c := range f.containers {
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

func (f *fakeEngine) volume(_ context.Context, name string) (*volume, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if v, ok := f.volumes[name]; ok {
		return &volume{name: v.name, labels: maps.Clone(v.labels)}, nil
	}

	return nil, nil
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

	if n, ok := f.nets[name]; ok {
		return cloneNetwork(n), nil
	}

	return nil, nil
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

func (f *fakeEngine) imageLocked(ref string) *fakeImage {
	if img, ok := f.images[ref]; ok {
		return img
	}

	for _, img := range f.images {
		if slices.Contains(img.tags, ref) {
			return img
		}
	}

	return nil
}

func (f *fakeEngine) image(_ context.Context, ref string) (*image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if img := f.imageLocked(ref); img != nil {
		return &image{id: img.id, labels: maps.Clone(img.labels), tags: slices.Clone(img.tags)}, nil
	}

	return nil, nil
}

func (f *fakeEngine) build(_ context.Context, tag string, labels map[string]string, containerfile string) error {
	if err := f.write("build"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// The tag moves to the new image, and the old one is left untagged.
	for _, img := range f.images {
		img.tags = slices.DeleteFunc(img.tags, func(t string) bool { return t == tag })
	}

	id := f.newID("i")
	f.images[id] = &fakeImage{image: image{id: id, labels: maps.Clone(labels)}, tags: []string{tag}}
	f.builds = append(f.builds, containerfile)

	return nil
}

func (f *fakeEngine) createVolume(_ context.Context, name string, labels map[string]string) error {
	if err := f.write("createVolume"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.volumes[name]; ok {
		return fmt.Errorf("volume with name %s already exists", name)
	}

	f.volumes[name] = &volume{name: name, labels: maps.Clone(labels)}

	return nil
}

func (f *fakeEngine) createContainer(_ context.Context, spec containerSpec) (string, error) {
	if err := f.write("createContainer"); err != nil {
		return "", err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.containerLocked(spec.name) != nil {
		return "", fmt.Errorf("the container name %q is already in use", spec.name)
	}

	img := f.imageLocked(spec.image)
	if img == nil {
		return "", fmt.Errorf("image %s not known", spec.image)
	}

	// As podman does, a volume that does not exist is made, unlabeled.
	for _, m := range spec.mounts {
		if _, ok := f.volumes[m.volume]; !ok {
			f.volumes[m.volume] = &volume{name: m.volume}
		}
	}

	if _, ok := f.nets[spec.network]; spec.network != "" && !ok {
		return "", fmt.Errorf("unable to find network with name or ID %s", spec.network)
	}

	// A container has its image's labels, and its own over them, and is on
	// podman's default network unless it is given another.
	labels := maps.Clone(img.labels)
	maps.Copy(labels, spec.labels)

	id := f.newID("c")
	f.containers[id] = &container{
		id: id, name: spec.name, status: "created", labels: labels, networks: []string{cmp.Or(spec.network, "podman")},
		image: img.id,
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

	c, ok := f.containers[id]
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

	return users, nil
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

	if c, ok := f.containers[id]; !ok || !c.running() {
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

	if c, ok := f.containers[id]; !ok || !c.running() {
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

	if _, ok := f.containers[id]; !ok {
		return fmt.Errorf("no container with ID %s", id)
	}

	delete(f.containers, id)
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

	delete(f.volumes, name)

	return nil
}

func (f *fakeEngine) removeImage(_ context.Context, ref string) error {
	if err := f.write("removeImage"); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	img := f.imageLocked(ref)
	if img == nil {
		return fmt.Errorf("image %s not known", ref)
	}

	for id, spec := range f.uses {
		if spec.image == img.id {
			return fmt.Errorf("image %s is in use by container %s", ref, id)
		}
	}

	delete(f.images, img.id)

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
