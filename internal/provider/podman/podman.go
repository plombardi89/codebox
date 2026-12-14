package podman

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// Name is the identifier under which this provider is registered and the
// value accepted by the --provider flag.
const Name = "podman"

// Provider data keys persisted in Box.ProviderData.
const (
	KeyContainerID     = "container_id"
	KeyHomeVolume      = "home_volume"
	KeyTailscaleVolume = "tailscale_volume"
	KeyImage           = "image"
	KeyNetwork         = "network"

	// KeyImageID is the ID of the image codebox built, which the box's tag
	// must still name: an image built from it, and tagged as it is, has
	// its labels too.
	KeyImageID = "image_id"

	// KeyPreviousImages are the IDs of the images rebuilds replaced, until
	// they are removed, separated by spaces: untagged, nothing else would
	// find them.
	KeyPreviousImages = "previous_images"

	// KeyHost is the name of the machine the box runs on.
	KeyHost = "host"
)

// labelKind says what of a box's a resource is. A container has its image's
// labels, the box's included, so a container made from a box's image by
// anything else would otherwise pass for the box's own: only one codebox
// made is labeled a container.
const (
	labelKind     = "codebox-kind"
	kindContainer = "container"
	kindImage     = "image"
)

// withKind returns labels, with the kind of resource they label.
func withKind(labels map[string]string, kind string) map[string]string {
	out := maps.Clone(labels)
	if out == nil {
		out = map[string]string{}
	}

	out[labelKind] = kind

	return out
}

// resourceKeys are the ProviderData keys that record a box's resources.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var resourceKeys = []string{KeyContainerID, KeyHomeVolume, KeyTailscaleVolume, KeyImage, KeyNetwork}

// Where a box's volumes are mounted: the dev user's home, and Tailscale's
// state, which holds the box's identity on the tailnet.
const (
	homePath      = "/home/" + boxsetup.User
	tailscalePath = "/var/lib/tailscale"
)

// Config is the podman provider's configuration. It has no settings.
type Config struct{}

// New returns a podman provider that logs to log.
func New(log *slog.Logger) provider.Provider {
	return &podmanProvider{
		log: log, engine: newPodmanCLI(), hostname: os.Hostname, getenv: os.Getenv,
		machineVM: runtime.GOOS == "darwin",
	}
}

// podmanProvider runs boxes as rootless podman containers on this machine.
//
// A box is a container running systemd, built from an image of its own, with
// two volumes: the dev user's home, and Tailscale's state. It has no public
// address: it joins the tailnet in userspace mode, and is reached there with
// Tailscale SSH. It runs on the machine that created it, and only there can
// it be started, stopped or deleted.
type podmanProvider struct {
	log    *slog.Logger
	engine engine

	// hostname returns this machine's name. A variable for tests.
	hostname func() (string, error)

	// machineVM is set where podman always runs containers in a VM of its
	// own, a podman machine, which it reaches as a podman service: macOS.
	machineVM bool

	// getenv reads codebox's environment. A variable for tests.
	getenv func(string) string
}

// errEngine reports a podman that does not run containers as a box needs.
var errEngine = errors.New("podman does not run containers as a box needs")

// remoteSelectors are the environment variables that point podman at a
// podman service elsewhere.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var remoteSelectors = []string{"CONTAINER_HOST", "CONTAINER_CONNECTION"}

// checkEngine refuses a podman that does not run containers rootless, on
// this machine. Every operation checks it, before it acts on a box. A
// rootful container's root is the machine's, and may change the routes that
// keep a box off the networks around it; and a box's state records this
// machine as where it runs, which a podman service elsewhere would make
// untrue, and which would be given the box's auth key.
//
// On macOS podman always runs containers through a service, in a VM of its
// own, a podman machine: there the default connection must be a podman
// machine's. Anywhere, podman pointed elsewhere by its environment is
// refused.
func (p *podmanProvider) checkEngine(ctx context.Context) error {
	for _, name := range remoteSelectors {
		if p.getenv(name) != "" {
			return fmt.Errorf("%s points podman at a podman service, which may be on another machine: %w; "+
				"unset it, so that a box runs on this machine's podman, as its state records", name, errEngine)
		}
	}

	info, err := p.engine.info(ctx)
	if err != nil {
		return fmt.Errorf("asking podman how it runs containers: %w", err)
	}

	switch {
	case !info.rootless:
		return fmt.Errorf("podman runs containers as root here: %w; codebox runs a box only with rootless "+
			"podman, run as yourself rather than with sudo", errEngine)
	case info.remote && !p.machineVM:
		return fmt.Errorf("podman runs containers through a podman service, which may be on another machine: "+
			"%w; make a local connection the default ('podman system connection'), so that a box runs on "+
			"this machine, as its state records", errEngine)
	case info.remote:
		return p.checkMachine(ctx)
	}

	return nil
}

// checkMachine refuses a podman on macOS whose default connection is not a
// podman machine's.
func (p *podmanProvider) checkMachine(ctx context.Context) error {
	connections, err := p.engine.connections(ctx)
	if err != nil {
		return fmt.Errorf("listing podman's connections: %w", err)
	}

	for _, c := range connections {
		if !c.isDefault {
			continue
		}

		if c.isMachine {
			return nil
		}

		return fmt.Errorf("podman's default connection, %s, is not a podman machine's, and may be to another "+
			"machine: %w; make a podman machine's connection the default ('podman system connection default')",
			c.name, errEngine)
	}

	return fmt.Errorf("podman has no default connection, to a podman machine: %w; start one with "+
		"'podman machine init' and 'podman machine start'", errEngine)
}

var (
	_ provider.TailscaleSSH    = (*podmanProvider)(nil)
	_ provider.SelfProvisioner = (*podmanProvider)(nil)
)

func (p *podmanProvider) Name() string { return Name }

func (p *podmanProvider) RegisterFlags(*pflag.FlagSet) {}

func (p *podmanProvider) ParseConfig(*pflag.FlagSet) (provider.Config, error) {
	return &Config{}, nil
}

func (p *podmanProvider) UsesTailscaleSSH() bool { return true }

func (p *podmanProvider) ProvisionsBoxes() bool { return true }

// names are the names of a box's resources. A container's name, as a
// volume's, is unique on the machine; its image is named after its key pair
// too, so that it is a box's own whatever other box has the same name.
type names struct {
	container, homeVolume, tailscaleVolume, image, network, hostname string
}

func resourceNames(box, keyID string) names {
	base := boxname.HostPrefix + box

	return names{
		container:       base,
		homeVolume:      base + "-home",
		tailscaleVolume: base + "-tailscale",
		image:           "localhost/" + base + ":" + keyID,
		network:         base,
		hostname:        cloudinit.TailscaleHostname(box),
	}
}

// errOtherHost reports a box that runs on another machine than this one.
var errOtherHost = errors.New("the box runs on another machine")

// checkHost refuses a box that runs on another machine: its container and
// volumes are there, and podman here does not see them. One with none
// recorded is taken to be this machine's.
func (p *podmanProvider) checkHost(st *state.Box) error {
	recorded := st.ProviderData[KeyHost]
	if recorded == "" {
		return nil
	}

	host, err := p.hostname()
	if err != nil {
		return fmt.Errorf("finding this machine's name, to check box %q runs on it: %w", st.Name, err)
	}

	if host != recorded {
		return fmt.Errorf("box %q is a podman container on %s, and this is %s: %w; run the command there",
			st.Name, recorded, host, errOtherHost)
	}

	return nil
}

// boxResources are a box's resources, as resolve found them. A nil field is
// a resource the box does not have.
type boxResources struct {
	container                   *container
	homeVolume, tailscaleVolume *volume
	image                       *image
	network                     *network

	// foreign names resources named as the box's would be but labeled
	// for another box, such as one of the same name in another data
	// directory. Names are unique on the machine, so they block creating
	// the box's own.
	foreign []string
}

// lookups collects what resolve looked for by what the box's state records,
// and did not find.
type lookups struct {
	recorded, missing []string
}

// resolve finds the box's resources. Every operation calls it before it acts
// on any of them.
//
// The resources the box's state records are looked up by their container ID
// or name. Each found must be labeled as the box's, or nothing is done to it
// (provider.ErrNotOwned). If none is found, the box is refused too
// (provider.ErrNothingFound): podman for another user, or on another machine,
// finds none of them either.
//
// A resource the state does not record, as after a forced exit during a
// create, which saves nothing, is looked for by the name the box would have
// given it, and recorded if its labels show it is the box's.
func (p *podmanProvider) resolve(ctx context.Context, req provider.Request) (*boxResources, error) {
	key, err := provider.RequireKeyID(req)
	if err != nil {
		return nil, err
	}

	st := req.Box

	if err := p.checkHost(st); err != nil {
		return nil, err
	}

	if err := p.checkEngine(ctx); err != nil {
		return nil, err
	}

	n := resourceNames(st.Name, key)
	owned := func(labels map[string]string) bool { return provider.OwnedBy(labels, st.Name, key) }
	ownedContainer := func(labels map[string]string) bool { return owned(labels) && labels[labelKind] == kindContainer }
	ownedNetwork := func(labels map[string]string) bool { return owned(labels) && labels[labelKind] == kindNetwork }

	var (
		res   boxResources
		found lookups
	)

	// recorded reports whether a resource recorded under recordKey that
	// get found is the box's, by ours, refusing it if it is not.
	recorded := func(recordKey, what string, exists bool, labels map[string]string,
		ours func(map[string]string) bool,
	) (bool, error) {
		desc := what + " " + st.ProviderData[recordKey]
		found.recorded = append(found.recorded, desc)

		switch {
		case !exists:
			found.missing = append(found.missing, desc)

			return false, nil
		case !ours(labels):
			return false, fmt.Errorf("%s, recorded for box %q, is not labeled as the box's: %w",
				desc, st.Name, provider.ErrNotOwned)
		}

		return true, nil
	}

	if ref := st.ProviderData[KeyContainerID]; ref != "" {
		c, err := p.engine.container(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("looking up container %s: %w", ref, err)
		}

		if ok, err := recorded(KeyContainerID, "container", c != nil, labelsOf(c), ownedContainer); err != nil {
			return nil, err
		} else if ok {
			res.container = c
		}
	}

	for _, v := range []struct {
		key string
		dst **volume
	}{{KeyHomeVolume, &res.homeVolume}, {KeyTailscaleVolume, &res.tailscaleVolume}} {
		ref := st.ProviderData[v.key]
		if ref == "" {
			continue
		}

		vol, err := p.engine.volume(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("looking up volume %s: %w", ref, err)
		}

		if ok, err := recorded(v.key, "volume", vol != nil, volumeLabels(vol), owned); err != nil {
			return nil, err
		} else if ok {
			*v.dst = vol
		}
	}

	if ref := st.ProviderData[KeyImage]; ref != "" {
		img, err := p.engine.image(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("looking up image %s: %w", ref, err)
		}

		ok, err := recorded(KeyImage, "image", img != nil, imageLabels(img), owned)

		switch id := st.ProviderData[KeyImageID]; {
		case err != nil:
			return nil, err
		case ok && id != "" && img.id != id:
			return nil, fmt.Errorf("image %s, recorded for box %q, is not the image codebox built for it (%s), "+
				"but one tagged as it was: %w", ref, st.Name, id, provider.ErrNotOwned)
		case ok:
			res.image = img
		}
	}

	if ref := st.ProviderData[KeyNetwork]; ref != "" {
		nw, err := p.engine.network(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("looking up network %s: %w", ref, err)
		}

		if ok, err := recorded(KeyNetwork, "network", nw != nil, networkLabels(nw), ownedNetwork); err != nil {
			return nil, err
		} else if ok {
			res.network = nw
		}
	}

	if len(found.recorded) > 0 && len(found.missing) == len(found.recorded) {
		return nil, fmt.Errorf("none of the resources recorded for box %q (%s) exist in podman here: %w",
			st.Name, strings.Join(found.recorded, ", "), provider.ErrNothingFound)
	}

	if err := p.findUnrecorded(ctx, st, n, owned, ownedContainer, ownedNetwork, &res); err != nil {
		return nil, err
	}

	return &res, nil
}

// findUnrecorded looks for the box's resources the box's state does not
// record, by the names the box gives them, and records each one labeled as
// the box's. One labeled for another box is noted in res, and left alone, as
// is a container that holds the name of the box's but is not the box's own,
// recorded or not: the box's next container needs the name.
//
// A container is taken for the box's by its name only if none is recorded,
// and it was made from the box's image, if it has one: one made by a create
// cut short before it was recorded. Labels alone do not tell: a 'podman
// commit' of the box's container makes an image with its labels, and so has
// a container made from that.
func (p *podmanProvider) findUnrecorded(
	ctx context.Context, st *state.Box, n names, owned, ownedContainer, ownedNetwork func(map[string]string) bool,
	res *boxResources,
) error {
	record := func(what, recordKey, ref string) {
		p.log.Warn("found the box's unrecorded "+what, "name", st.Name, recordKey, ref)
		st.EnsureProviderData()
		st.ProviderData[recordKey] = ref
	}

	for _, v := range []struct {
		key, name string
		dst       **volume
	}{{KeyHomeVolume, n.homeVolume, &res.homeVolume}, {KeyTailscaleVolume, n.tailscaleVolume, &res.tailscaleVolume}} {
		if st.ProviderData[v.key] != "" {
			continue
		}

		vol, err := p.engine.volume(ctx, v.name)
		if err != nil {
			return fmt.Errorf("looking up volume %s: %w", v.name, err)
		}

		switch {
		case vol == nil:
		case owned(vol.labels):
			*v.dst = vol
			record("volume", v.key, vol.name)
		default:
			res.foreign = append(res.foreign, "volume "+v.name)
		}
	}

	if st.ProviderData[KeyImage] == "" {
		img, err := p.engine.image(ctx, n.image)
		if err != nil {
			return fmt.Errorf("looking up image %s: %w", n.image, err)
		}

		switch {
		case img == nil:
		case owned(img.labels):
			res.image = img
			record("image", KeyImage, n.image)
		default:
			res.foreign = append(res.foreign, "image "+n.image)
		}
	}

	// The image the box's container is made from: the one recorded, or,
	// with none, the box's image, found by its tag.
	built := st.ProviderData[KeyImageID]
	if built == "" && res.image != nil {
		built = res.image.id
	}

	c, err := p.engine.container(ctx, n.container)
	if err != nil {
		return fmt.Errorf("looking up container %s: %w", n.container, err)
	}

	switch {
	case c == nil:
	case res.container != nil && c.id == res.container.id:
	case st.ProviderData[KeyContainerID] == "" && ownedContainer(c.labels) && (built == "" || c.image == built):
		res.container = c
		record("container", KeyContainerID, c.id)
	default:
		res.foreign = append(res.foreign, "container "+n.container)
	}

	if st.ProviderData[KeyNetwork] == "" {
		nw, err := p.engine.network(ctx, n.network)
		if err != nil {
			return fmt.Errorf("looking up network %s: %w", n.network, err)
		}

		switch {
		case nw == nil:
		case ownedNetwork(nw.labels):
			res.network = nw
			record("network", KeyNetwork, nw.name)
		default:
			res.foreign = append(res.foreign, "network "+n.network)
		}
	}

	// What the box has is here.
	if st.ProviderData[KeyHost] == "" && (res.container != nil || res.homeVolume != nil ||
		res.tailscaleVolume != nil || res.image != nil || res.network != nil) {
		host, err := p.hostname()
		if err != nil {
			return fmt.Errorf("finding this machine's name: %w", err)
		}

		st.ProviderData[KeyHost] = host
	}

	return nil
}

func labelsOf(c *container) map[string]string {
	if c == nil {
		return nil
	}

	return c.labels
}

func volumeLabels(v *volume) map[string]string {
	if v == nil {
		return nil
	}

	return v.labels
}

func networkLabels(n *network) map[string]string {
	if n == nil {
		return nil
	}

	return n.labels
}

func imageLabels(i *image) map[string]string {
	if i == nil {
		return nil
	}

	return i.labels
}

func (p *podmanProvider) Up(ctx context.Context, req provider.Request) error {
	st := req.Box
	create := !req.UserData.IsZero()

	res, err := p.resolve(ctx, req)
	if create && errors.Is(err, provider.ErrNothingFound) {
		// A create request is how a box none of whose resources exist is
		// created afresh: the records of what is gone are dropped, and the
		// box is looked for again as one that recorded nothing.
		p.log.Warn("none of the box's recorded resources exist; creating it afresh", "name", st.Name)

		for _, k := range resourceKeys {
			delete(st.ProviderData, k)
		}

		res, err = p.resolve(ctx, req)
	}

	if err != nil {
		return err
	}

	if res.container != nil {
		return p.resume(ctx, req, res)
	}

	// A container deleted outside codebox must not wedge the box: its
	// record is dropped, and a new one is made.
	if id := st.ProviderData[KeyContainerID]; id != "" {
		p.log.Warn("recorded container no longer exists", "name", st.Name, "container_id", id)
		delete(st.ProviderData, KeyContainerID)
	}

	st.VMID = ""

	if !create {
		return provider.ErrNeedsCreate
	}

	return p.create(ctx, req, res)
}

// resume starts the box's container, if it is not running, and makes sure
// it is on the tailnet. Tailscale's state is in a volume of its own, so a
// box is back on the tailnet as before -- unless it never joined, its create
// stopped first, or Tailscale removed its machine, as it does an ephemeral
// one's once it has been offline a while. Such a box is joined again, with
// the request's auth key; without one, Up asks for it, with
// provider.ErrNeedsJoin. The container, and what is on it, is kept.
func (p *podmanProvider) resume(ctx context.Context, req provider.Request, res *boxResources) error {
	st, c := req.Box, res.container
	st.VMID = c.id

	// It is kept off the networks around it, or not started.
	if err := p.checkKeptOff(ctx, st, req.KeyID, c, resourceNames(st.Name, req.KeyID)); err != nil {
		return err
	}

	switch {
	case c.paused():
		p.log.Info("unpausing the box's container", "name", st.Name)

		if err := p.engine.unpause(ctx, c.id); err != nil {
			return fmt.Errorf("unpausing container %s: %w", c.name, err)
		}

	case !c.running():
		p.log.Info("starting the box's container", "name", st.Name, "status", c.status)

		if err := p.engine.start(ctx, c.id); err != nil {
			return fmt.Errorf("starting container %s: %w", c.name, err)
		}
	}

	login, err := p.engine.loginState(ctx, c.id)
	if err != nil {
		return fmt.Errorf("finding whether box %q is on the tailnet: %w", st.Name, err)
	}

	switch login {
	case "Running":

	case "NeedsLogin", "Stopped":
		if req.TailscaleAuthKey.IsZero() {
			return fmt.Errorf("box %q is not on the tailnet (Tailscale on it reports %s): its create stopped "+
				"before it joined, or Tailscale removed its machine: %w", st.Name, login, provider.ErrNeedsJoin)
		}

		if err := p.join(ctx, st, c.id, cloudinit.TailscaleHostname(st.Name), req.TailscaleAuthKey); err != nil {
			return err
		}

	case "NeedsMachineAuth":
		return fmt.Errorf("box %q has joined the tailnet, and is waiting to be approved in the Tailscale admin "+
			"console", st.Name)

	default:
		return fmt.Errorf("box %q is not on the tailnet: Tailscale on it reports %s; 'tailscale status' "+
			"on the box, through 'podman exec', may say why", st.Name, login)
	}

	st.SetUp("")

	return nil
}

// checkCreate refuses to create the box's container, as req asks, among res,
// the box's resources as resolve found them, for what would make the create
// fail once it has started. Up calls it before it creates anything, and
// CheckRebuild before 'up --recreate' destroys the container.
func checkCreate(req provider.Request, res *boxResources) (string, error) {
	if _, ok := req.Config.(*Config); !ok {
		return "", fmt.Errorf("the podman provider was given another provider's configuration (%T)", req.Config)
	}

	if len(res.foreign) > 0 {
		return "", fmt.Errorf("%s already exist in podman here but were not created for box %q; they may "+
			"belong to a box of the same name in another data directory. Choose a different box name",
			strings.Join(res.foreign, " and "), req.Box.Name)
	}

	if req.Box.Network != state.NetworkTailscale || req.TailscaleAuthKey.IsZero() {
		return "", fmt.Errorf("box %q: a podman box is reached only over the tailnet, and joins it with "+
			"TAILSCALE_AUTHKEY, which is not set", req.Box.Name)
	}

	return containerfile(boxsetup.Config{BoxName: req.Box.Name, ExtraPackages: req.ExtraPackages})
}

// errVolumeInUse reports a box's volume that a container besides the box's
// own uses.
var errVolumeInUse = errors.New("a volume of the box's is used by a container that is not the box's")

// checkVolumesFree refuses the box's volumes, in res, if a container besides
// the box's own uses either: podman would not remove it, and the box's other
// volume, its home, say, would be gone by then; nor is a new container of the
// box's to share it.
func (p *podmanProvider) checkVolumesFree(ctx context.Context, st *state.Box, res *boxResources) error {
	for _, v := range []*volume{res.homeVolume, res.tailscaleVolume} {
		if v == nil {
			continue
		}

		users, err := p.engine.volumeUsers(ctx, v.name)
		if err != nil {
			return fmt.Errorf("finding what uses volume %s: %w", v.name, err)
		}

		others := slices.DeleteFunc(users, func(id string) bool { return res.container != nil && id == res.container.id })
		if len(others) > 0 {
			return fmt.Errorf("volume %s of box %q is used by container %s: %w; remove that container, "+
				"or stop it using the volume", v.name, st.Name, strings.Join(others, ", "), errVolumeInUse)
		}
	}

	return nil
}

// checkMounts checks, once the box's container id is made, that both
// volumes it mounts are the box's. podman makes a volume a container mounts
// that does not exist, unlabeled, and one removed since the create looked
// would be: the container then goes, before it is started or given a key.
func (p *podmanProvider) checkMounts(
	ctx context.Context, st *state.Box, id string, n names, labels map[string]string,
) error {
	for _, name := range []string{n.homeVolume, n.tailscaleVolume} {
		v, err := p.engine.volume(ctx, name)
		if err != nil {
			return fmt.Errorf("looking up volume %s: %w", name, err)
		}

		if v != nil && provider.OwnedBy(v.labels, st.Name, labels[provider.LabelKey]) {
			continue
		}

		err = fmt.Errorf("volume %s, which box %q's new container mounts, is not the box's: the box's was "+
			"removed while the box was being created, and podman, or something else, made this one in its "+
			"place, which holds nothing of the box's; the new container is removed: remove the volume with "+
			"'podman volume rm %s', and run 'codebox up %s' again", name, st.Name, name, st.Name)

		if v == nil {
			err = fmt.Errorf("volume %s, which box %q's new container mounts, is gone: it was removed while "+
				"the box was being created; the new container is removed: run 'codebox up %s' again",
				name, st.Name, st.Name)
		}

		if rmErr := p.engine.removeContainer(ctx, id); rmErr != nil {
			return errors.Join(err, fmt.Errorf("removing the new container: %w", rmErr))
		}

		delete(st.ProviderData, KeyContainerID)
		st.VMID = ""

		return err
	}

	return nil
}

// ensureNetwork makes sure the box has its network, have if it has one,
// which must keep it off the networks around it, and creates it, and
// records it, if it has not.
func (p *podmanProvider) ensureNetwork(
	ctx context.Context, req provider.Request, n names, labels map[string]string, have *network,
) error {
	if have != nil {
		return checkNetwork(have)
	}

	if err := p.createNetwork(ctx, n.network, labels); err != nil {
		return err
	}

	req.Box.ProviderData[KeyNetwork] = n.network

	return req.SaveCheckpoint()
}

// checkBoxContainer checks the box's new container, id, is kept off the
// networks around it, before it is started or given the key.
func (p *podmanProvider) checkBoxContainer(ctx context.Context, st *state.Box, key, id string, n names) error {
	c, err := p.engine.container(ctx, id)
	if err != nil {
		return fmt.Errorf("looking up container %s: %w", id, err)
	}

	if c == nil {
		return fmt.Errorf("container %s is gone", id)
	}

	return p.checkKeptOff(ctx, st, key, c, n)
}

// checkKeptOff checks, just before the box's container c is started, or
// resumed, that it is kept off the networks around it: that it is on the
// box's network alone, without the capabilities that would let root on the
// box change its routes, and that the network, looked up afresh, is the
// box's, as codebox creates one. podman attaches a container to a network
// by its name, which another network may have taken since it was checked.
func (p *podmanProvider) checkKeptOff(ctx context.Context, st *state.Box, key string, c *container, n names) error {
	if err := checkContainer(c, n.network); err != nil {
		return err
	}

	nw, err := p.engine.network(ctx, n.network)
	if err != nil {
		return fmt.Errorf("looking up network %s: %w", n.network, err)
	}

	switch {
	case nw == nil:
		return fmt.Errorf("network %s, which box %q's container is on, is gone: %w; 'codebox up %s "+
			"--recreate' makes the box again", n.network, st.Name, errUnsafeNetwork, st.Name)
	case !provider.OwnedBy(nw.labels, st.Name, key) || nw.labels[labelKind] != kindNetwork:
		return fmt.Errorf("network %s, which box %q's container is on, is not labeled as the box's: %w",
			n.network, st.Name, provider.ErrNotOwned)
	}

	return checkNetwork(nw)
}

// CheckRebuild implements provider.Provider. It refuses what the create
// would, and what would stop the box's container and volumes being removed
// first, changing nothing in podman or in req.Box.
func (p *podmanProvider) CheckRebuild(ctx context.Context, req provider.Request) error {
	box := *req.Box
	box.ProviderData = maps.Clone(req.Box.ProviderData)
	req.Box = &box

	res, err := p.resolve(ctx, req)
	if errors.Is(err, provider.ErrNothingFound) {
		// The box is created afresh, as Up creates it.
		for _, k := range resourceKeys {
			delete(box.ProviderData, k)
		}

		res, err = p.resolve(ctx, req)
	}

	if err != nil {
		return err
	}

	if _, err := checkCreate(req, res); err != nil {
		return err
	}

	if err := p.checkVolumesFree(ctx, req.Box, res); err != nil {
		return err
	}

	if res.network != nil {
		return checkNetwork(res.network)
	}

	return nil
}

// create builds the box's image and creates its container, with whatever
// volumes res lacks, starts it and joins it to the tailnet.
func (p *podmanProvider) create(ctx context.Context, req provider.Request, res *boxResources) error {
	st, key := req.Box, req.KeyID

	file, err := checkCreate(req, res)
	if err != nil {
		return err
	}

	if err := p.checkVolumesFree(ctx, st, res); err != nil {
		return err
	}

	host, err := p.hostname()
	if err != nil {
		return fmt.Errorf("finding this machine's name: %w", err)
	}

	n := resourceNames(st.Name, key)
	labels := provider.OwnerLabels(st.Name, key)

	// What the box makes is on this machine. Each resource is recorded as
	// soon as it is made, and saved before the next is: one made but not
	// recorded, by a create killed in between, is found by its name.
	st.EnsureProviderData()
	st.ProviderData[KeyHost] = host

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	if err := p.ensureNetwork(ctx, req, n, labels, res.network); err != nil {
		return err
	}

	imageID, err := p.buildImage(ctx, req, n.image, withKind(labels, kindImage), file, res.image)
	if err != nil {
		return err
	}

	st.ProviderData[KeyImage] = n.image
	st.ProviderData[KeyImageID] = imageID

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	if err := p.removePreviousImages(ctx, st, key); err != nil {
		p.log.Warn("codebox tries again to remove the image at the box's next rebuild, or 'rm'",
			"name", st.Name, "error", err)
	}

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	for _, v := range []struct {
		key, name string
		have      *volume
	}{{KeyHomeVolume, n.homeVolume, res.homeVolume}, {KeyTailscaleVolume, n.tailscaleVolume, res.tailscaleVolume}} {
		if v.have != nil {
			continue
		}

		if err := p.engine.createVolume(ctx, v.name, labels); err != nil {
			return fmt.Errorf("creating volume %s: %w", v.name, err)
		}

		st.ProviderData[v.key] = v.name

		if err := req.SaveCheckpoint(); err != nil {
			return err
		}
	}

	p.log.Info("creating the box's container", "name", st.Name, "container", n.container)

	// From the image built, by its ID: the tag may have been moved since.
	id, err := p.engine.createContainer(ctx, containerSpec{
		name: n.container, hostname: n.hostname, image: imageID, network: n.network,
		labels: withKind(labels, kindContainer), capDrop: droppedCaps,
		mounts: []mount{{n.homeVolume, homePath}, {n.tailscaleVolume, tailscalePath}},
	})
	if err != nil {
		return fmt.Errorf("creating container %s: %w", n.container, err)
	}

	st.ProviderData[KeyContainerID] = id
	st.VMID = id

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	if err := p.checkMounts(ctx, st, id, n, labels); err != nil {
		return err
	}

	if err := p.checkBoxContainer(ctx, st, key, id, n); err != nil {
		return err
	}

	if err := p.engine.start(ctx, id); err != nil {
		return fmt.Errorf("starting container %s: %w", n.container, err)
	}

	if err := p.join(ctx, st, id, n.hostname, req.TailscaleAuthKey); err != nil {
		return err
	}

	st.SetUp("")
	st.Image = n.image

	return nil
}

// buildImage builds the box's image, as tag, from file, and returns its ID.
// The image is built afresh with each new container, and the one it
// replaces, was, if any, untagged, would be left behind: its ID is recorded
// first, for the caller, or a later rebuild, or 'rm', should this one be cut
// short, to remove. What every box has is built once, and reused.
func (p *podmanProvider) buildImage(
	ctx context.Context, req provider.Request, tag string, labels map[string]string, file string, was *image,
) (string, error) {
	st := req.Box

	if was != nil {
		ids := strings.Fields(st.ProviderData[KeyPreviousImages])
		if !slices.Contains(ids, was.id) {
			st.ProviderData[KeyPreviousImages] = strings.Join(append(ids, was.id), " ")
		}
	}

	// The tag is to name another image, which a create cut short before
	// recording it must not have refused as one codebox did not build.
	delete(st.ProviderData, KeyImageID)

	if err := req.SaveCheckpoint(); err != nil {
		return "", err
	}

	p.log.Info("building the box's image; the first build on this machine takes some minutes",
		"name", st.Name, "image", tag)

	if err := p.engine.build(ctx, tag, labels, file); err != nil {
		return "", fmt.Errorf("building the box's image: %w", err)
	}

	built, err := p.engine.image(ctx, tag)
	if err != nil || built == nil {
		return "", fmt.Errorf("looking up image %s, just built: %w", tag, errors.Join(err, errors.New("not found")))
	}

	return built.id, nil
}

// removePreviousImages removes the images rebuilds replaced, which are
// recorded, that are the box's, and that nothing uses -- the box's image
// itself, should a build have made the same one -- and clears their record.
// One that cannot be removed now is kept recorded, for the next try. It
// returns the first failure.
func (p *podmanProvider) removePreviousImages(ctx context.Context, st *state.Box, key string) error {
	var (
		kept  []string
		first error
	)

	for _, id := range strings.Fields(st.ProviderData[KeyPreviousImages]) {
		if err := p.dropPreviousImage(ctx, st, key, id); err != nil {
			kept = append(kept, id)
			first = cmp.Or(first, fmt.Errorf("removing image %s, which the box's was rebuilt from: %w", id, err))
		}
	}

	if len(kept) == 0 {
		delete(st.ProviderData, KeyPreviousImages)
	} else {
		st.ProviderData[KeyPreviousImages] = strings.Join(kept, " ")
	}

	return first
}

// dropPreviousImage removes the image id a rebuild replaced, unless it is
// gone, not the box's, or the box's image still -- or has a tag, which only
// something else can have given it, once the box's moved to the new image:
// that is kept, as whatever tagged it wants it, and no longer codebox's to
// remove.
func (p *podmanProvider) dropPreviousImage(ctx context.Context, st *state.Box, key, id string) error {
	img, err := p.engine.image(ctx, id)
	if err != nil || img == nil || !provider.OwnedBy(img.labels, st.Name, key) {
		return err
	}

	if tag := st.ProviderData[KeyImage]; tag != "" {
		current, err := p.engine.image(ctx, tag)
		if err != nil || (current != nil && current.id == img.id) {
			return err
		}
	}

	if len(img.tags) > 0 {
		p.log.Info("keeping an image the box's was rebuilt from, which has been tagged since",
			"name", st.Name, "image", id, "tags", img.tags)

		return nil
	}

	return p.removeImage(ctx, st, id)
}

// removeImage removes the box's image ref. One removed, but not every image
// it was built from, which a container a build cut short left holds, is
// removed: what is left is said, with how to remove it.
func (p *podmanProvider) removeImage(ctx context.Context, st *state.Box, ref string) error {
	err := p.engine.removeImage(ctx, ref)
	if !errors.Is(err, errImageParentsKept) {
		return err
	}

	p.log.Warn("removed the box's image, but not images it was built from, which containers an image build "+
		"left when it was cut short hold; 'podman ps --external' lists them, as <image>-working-container, and "+
		"'podman rm --force <id>', then 'podman image prune', removes them. codebox leaves them: it cannot tell "+
		"them from those of a build that is running", "name", st.Name, "image", ref, "error", err)

	return nil
}

// authKeyPath is where the box's Tailscale auth key is put, for 'tailscale
// up' to read: /run is a tmpfs, so the key never reaches a volume or an
// image, and it is deleted once used. It is handed over on standard input,
// not on a command line every process on the box could read.
const authKeyPath = "/run/codebox/ts-authkey"

// joinTimeout is how long a box is given to join the tailnet.
const joinTimeout = 2 * time.Minute

// joinScript joins the box to the tailnet, as the hostname its first
// argument names, with the auth key on its standard input. It waits for
// tailscaled, which systemd starts as the container boots, and runs
// Tailscale SSH. The box keeps its own DNS settings; in userspace mode,
// Tailscale changes no firewall.
const joinScript = `set -u
umask 077
mkdir -p /run/codebox
cat > ` + authKeyPath + `
i=0
until [ -S /run/tailscale/tailscaled.sock ]; do
	i=$((i + 1))
	if [ "$i" -gt 60 ]; then echo "tailscaled did not start" >&2; rm -f ` + authKeyPath + `; exit 1; fi
	sleep 1
done
tailscale up --auth-key=file:` + authKeyPath + ` --hostname="$1" --ssh --accept-dns=false --timeout=90s
status=$?
rm -f ` + authKeyPath + `
exit "$status"
`

// join joins the box's container, id, to the tailnet as hostname, with
// authKey. A container that cannot join is kept, with whatever is on it: the
// next 'up' finds it not on the tailnet, and joins it again.
func (p *podmanProvider) join(ctx context.Context, st *state.Box, id, hostname string, authKey provider.Secret) error {
	p.log.Info("joining the box to the tailnet", "name", st.Name, "hostname", hostname)

	joinCtx, cancel := context.WithTimeout(ctx, joinTimeout)
	defer cancel()

	out, err := p.engine.exec(joinCtx, id, strings.NewReader(authKey.Reveal()), "sh", "-c", joinScript, "join", hostname)
	if err == nil {
		return nil
	}

	// What failed is reported, but never the key, should anything have
	// repeated it, with whatever space around it trimmed, as podman's own
	// output is.
	redact := func(s string) string {
		for _, key := range []string{authKey.Reveal(), strings.TrimSpace(authKey.Reveal())} {
			if key != "" {
				s = strings.ReplaceAll(s, key, "[REDACTED]")
			}
		}

		return s
	}

	joinErr := fmt.Errorf("joining box %q to the tailnet: %s", st.Name, redact(err.Error()))
	if text := lastLines(redact(string(out)), 5); text != "" {
		joinErr = fmt.Errorf("%w: %s", joinErr, text)
	}

	if ctx.Err() != nil {
		return errors.Join(joinErr, ctx.Err())
	}

	return fmt.Errorf("%w; the auth key may be invalid, expired or awaiting approval in the Tailscale admin "+
		"console. 'codebox up %s' tries again", joinErr, st.Name)
}

func (p *podmanProvider) Down(ctx context.Context, req provider.Request) error {
	st := req.Box

	res, err := p.resolve(ctx, req)
	if err != nil {
		return err
	}

	c := res.container

	switch {
	case c == nil:
		p.log.Info("the box has no container, so there is nothing to stop", "name", st.Name)
	case c.stopped():
		p.log.Info("the box's container is already stopped", "name", st.Name)
	default:
		// podman stops no paused container.
		if c.paused() {
			if err := p.engine.unpause(ctx, c.id); err != nil {
				return fmt.Errorf("unpausing container %s, to stop it: %w", c.name, err)
			}
		}

		p.log.Info("stopping the box's container", "name", st.Name)

		if err := p.engine.stop(ctx, c.id); err != nil {
			return fmt.Errorf("stopping container %s: %w", c.name, err)
		}
	}

	st.SetDown()

	return nil
}

func (p *podmanProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	res, err := p.resolve(ctx, req)
	if err != nil {
		return err
	}

	return p.destroyContainer(ctx, req.Box, res)
}

// destroyContainer removes the box's container and its volumes, which hold
// its home directory and its identity on the tailnet, as a VM's disk does,
// and clears their records. A running box leaves the tailnet first, so that
// its name there is free for the container that replaces it.
func (p *podmanProvider) destroyContainer(ctx context.Context, st *state.Box, res *boxResources) error {
	if err := p.checkVolumesFree(ctx, st, res); err != nil {
		return err
	}

	if c := res.container; c != nil {
		if c.running() {
			if _, err := p.engine.exec(ctx, c.id, nil, "tailscale", "logout"); err != nil {
				p.log.Warn("the box could not leave the tailnet; remove it in the Tailscale admin console",
					"name", st.Name, "error", err)
			}
		}

		p.log.Info("removing the box's container", "name", st.Name)

		if err := p.engine.removeContainer(ctx, c.id); err != nil {
			return fmt.Errorf("removing container %s: %w", c.name, err)
		}
	}

	delete(st.ProviderData, KeyContainerID)
	st.VMID = ""

	for _, v := range []struct {
		key string
		vol *volume
	}{{KeyHomeVolume, res.homeVolume}, {KeyTailscaleVolume, res.tailscaleVolume}} {
		if v.vol != nil {
			if err := p.engine.removeVolume(ctx, v.vol.name); err != nil {
				return fmt.Errorf("removing volume %s: %w", v.vol.name, err)
			}
		}

		delete(st.ProviderData, v.key)
	}

	return nil
}

func (p *podmanProvider) Delete(ctx context.Context, req provider.Request) error {
	st := req.Box

	res, err := p.resolve(ctx, req)
	if err != nil {
		return err
	}

	if err := p.destroyContainer(ctx, st, res); err != nil {
		return err
	}

	if err := p.removePreviousImages(ctx, st, req.KeyID); err != nil {
		return err
	}

	if res.image != nil {
		ref := st.ProviderData[KeyImage]

		if err := p.removeImage(ctx, st, ref); err != nil {
			return fmt.Errorf("removing image %s: %w", ref, err)
		}
	}

	delete(st.ProviderData, KeyImage)
	delete(st.ProviderData, KeyImageID)

	if res.network != nil {
		if err := p.engine.removeNetwork(ctx, res.network.name); err != nil {
			return fmt.Errorf("removing network %s: %w", res.network.name, err)
		}
	}

	delete(st.ProviderData, KeyNetwork)

	return nil
}

func (p *podmanProvider) Status(ctx context.Context, req provider.Request) error {
	st := req.Box

	res, err := p.resolve(ctx, req)
	if err != nil {
		return err
	}

	c := res.container
	if c == nil {
		return fmt.Errorf("box %q has no container: %w", st.Name, provider.ErrNeedsCreate)
	}

	st.VMID = c.id

	switch c.status {
	case "running":
		st.Status = state.StatusUp
	case "exited", "stopped", "created", "configured", "initialized":
		st.Status = state.StatusDown
	default:
		st.Status = state.StatusUnknown
	}

	st.UpdatedAt = time.Now()

	return nil
}
