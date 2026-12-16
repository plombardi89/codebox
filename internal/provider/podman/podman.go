package podman

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/provider"
)

// Name is the identifier under which this provider is registered and the
// value accepted by the --provider flag.
const Name = "podman"

// The keys of Box.Resources: what Find found of a box, by its container's ID
// and its volumes' and network's names.
const (
	KeyContainerID     = "container_id"
	KeyHomeVolume      = "home_volume"
	KeyTailscaleVolume = "tailscale_volume"
	KeyNetwork         = "network"

	// KeyImage is the name of the build of the box's image (see isBuild)
	// its container was made from, or, without one, of its newest build,
	// and KeyImageID that build's ID.
	KeyImage   = "image"
	KeyImageID = "image_id"

	// KeyImages are the IDs of every build of the box's image, separated by
	// spaces: its container's, and those of earlier containers that could
	// not be removed when they were replaced, which a rebuild, or 'rm',
	// removes.
	KeyImages = "images"
)

// labelKind says what of a box's a resource is. A container has its image's
// labels, the box's included, so a container made from a box's image by
// anything else would otherwise pass for the box's own: only one codebox
// made is labeled a container.
const (
	labelKind     = "codebox-kind"
	kindContainer = "container"
	kindImage     = "image"
	kindVolume    = "volume"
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

// ownedAs reports whether labels mark a resource as one of kind that codebox
// created for the box called name.
func ownedAs(labels map[string]string, name, kind string) bool {
	return provider.OwnedBy(labels, name) && labels[labelKind] == kind
}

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
		log: log, engine: newPodmanCLI(), lookPath: exec.LookPath, getenv: os.Getenv,
		machineVM: runtime.GOOS == "darwin",
	}
}

// podmanProvider runs boxes as rootless podman containers on this machine.
//
// A box is a container running systemd, built from an image of its own, with
// two volumes: the dev user's home, and Tailscale's state. It has no public
// address: it joins the tailnet in userspace mode, and is reached there with
// Tailscale SSH. Its resources are this machine's podman's, as its user runs
// it, and only that podman finds them: another machine's, or another user's,
// is another account.
type podmanProvider struct {
	log    *slog.Logger
	engine engine

	// lookPath finds an executable, podman, as exec.LookPath does. A
	// variable for tests.
	lookPath func(file string) (string, error)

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

// ready refuses to look for a box, or act on one, without podman
// (provider.ErrNotConfigured), or with a podman that does not run containers
// as a box needs (see checkEngine).
func (p *podmanProvider) ready(ctx context.Context) error {
	if _, err := p.lookPath("podman"); err != nil {
		return errNoPodman
	}

	return p.checkEngine(ctx)
}

// checkEngine refuses a podman that does not run containers rootless, on
// this machine. Every operation checks it, Find and List too, before it
// looks for a box, or acts on one. A rootful container's root is the
// machine's, and may change the routes that keep a box off the networks
// around it; and a podman service elsewhere would run the box on a machine
// codebox knows nothing of, and be given the box's auth key.
//
// On macOS podman always runs containers through a service, in a VM of its
// own, a podman machine: there the default connection must be a podman
// machine's. Anywhere, podman pointed elsewhere by its environment is
// refused.
func (p *podmanProvider) checkEngine(ctx context.Context) error {
	for _, name := range remoteSelectors {
		if p.getenv(name) != "" {
			return fmt.Errorf("%s points podman at a podman service, which may be on another machine: %w; "+
				"unset it, so that a box runs on this machine's podman", name, errEngine)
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
			"this machine", errEngine)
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

func (p *podmanProvider) Name() string { return Name }

func (p *podmanProvider) RegisterFlags(*pflag.FlagSet) {}

func (p *podmanProvider) ParseConfig(*pflag.FlagSet) (provider.Config, error) {
	return &Config{}, nil
}

// names are the names of a box's resources, which are unique on the machine,
// and the repository of its builds (see isBuild).
type names struct {
	container, homeVolume, tailscaleVolume, network, hostname, repository string
}

// repositoryPrefix begins the repository of every box's builds.
const repositoryPrefix = "localhost/" + boxname.HostPrefix

// tagIDLength is how many digits of a build's ID its tag has.
const tagIDLength = 12

func resourceNames(box string) names {
	base := boxname.Hostname(box)

	return names{
		container:       base,
		homeVolume:      base + "-home",
		tailscaleVolume: base + "-tailscale",
		network:         base,
		hostname:        base,
		repository:      repositoryPrefix + box,
	}
}

// tag returns the tag of the build of the box's image whose ID is id: the
// repository of the box's builds, and the first digits of the ID, which
// tell a build from an image given its tag by hand (see isBuild).
func (n names) tag(id string) string {
	return n.repository + ":" + shortID(id)
}

// shortID returns the first digits of id, a container's or image's ID, as
// podman shows them.
func shortID(id string) string {
	return id[:min(len(id), tagIDLength)]
}

func (p *podmanProvider) Up(ctx context.Context, req provider.Request) error {
	box := req.Box
	box.EnsureResources()

	res, err := p.captured(ctx, box)
	if err != nil {
		return err
	}

	if res.container != nil {
		return p.resume(ctx, req, res)
	}

	// A container deleted outside codebox must not wedge the box: a new one
	// is made.
	if id := box.Resources[KeyContainerID]; id != "" {
		p.log.Warn("the box's container no longer exists", "name", box.Name, "container_id", id)
		delete(box.Resources, KeyContainerID)
	}

	box.VMID = ""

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
	box, c := req.Box, res.container
	box.VMID = c.id

	// It mounts the box's volumes, or is not started.
	if err := checkResumedMounts(box, c, res); err != nil {
		return err
	}

	// It is kept off the networks around it, or not started.
	if err := p.checkKeptOff(ctx, box, c); err != nil {
		return err
	}

	switch {
	case c.paused():
		req.Step("Unpausing container")
		p.log.Debug("unpausing the box's container", "name", box.Name)

		if err := p.engine.unpause(ctx, c.id); err != nil {
			return fmt.Errorf("unpausing container %s: %w", c.name, err)
		}

	case !c.running():
		req.Step("Starting container")
		p.log.Debug("starting the box's container", "name", box.Name, "status", c.status)

		if err := p.engine.start(ctx, c.id); err != nil {
			return fmt.Errorf("starting container %s: %w", c.name, err)
		}
	}

	if req.RejoinKey.IsZero() {
		req.Step("Checking Tailscale connection")
	}

	login, err := p.engine.loginState(ctx, c.id)
	if err != nil {
		return fmt.Errorf("finding whether box %q is on the tailnet: %w", box.Name, err)
	}

	switch login {
	case "Running":

	case "NeedsLogin", "Stopped":
		key := req.RejoinKey
		if req.Create != nil {
			key = req.Create.AuthKey
		}

		if key.IsZero() {
			return fmt.Errorf("box %q is not on the tailnet (Tailscale on it reports %s): its create stopped "+
				"before it joined, or Tailscale removed its machine: %w", box.Name, login, provider.ErrNeedsJoin)
		}

		req.Step("Joining Tailscale")

		if err := p.join(ctx, box, c.id, boxname.Hostname(box.Name), key); err != nil {
			return err
		}

	case "NeedsMachineAuth":
		return fmt.Errorf("box %q has joined the tailnet, and is waiting to be approved in the Tailscale admin "+
			"console", box.Name)

	default:
		return fmt.Errorf("box %q is not on the tailnet: Tailscale on it reports %s; 'tailscale status' "+
			"on the box, through 'podman exec', may say why", box.Name, login)
	}

	box.Status = provider.StatusUp

	return nil
}

// checkCreate refuses to create the box's container, as req asks, among res,
// the box's resources as captured found them, for what would make the create
// fail once it has started, and returns the Containerfile of the box's
// image. Up calls it before it creates anything, and CheckRebuild before 'up
// --recreate' destroys the container.
func (p *podmanProvider) checkCreate(ctx context.Context, req provider.Request, res *boxResources) (string, error) {
	if req.Create == nil {
		return "", provider.ErrNeedsCreate
	}

	if _, ok := req.Config.(*Config); !ok {
		return "", fmt.Errorf("the podman provider was given another provider's configuration (%T)", req.Config)
	}

	if req.Create.AuthKey.IsZero() {
		return "", fmt.Errorf("box %q: a podman box is reached only over the tailnet, and joins it with "+
			"TAILSCALE_AUTHKEY, which is not set", req.Box.Name)
	}

	file, err := containerfile(boxsetup.Config{BoxName: req.Box.Name, ExtraPackages: req.Create.Packages})
	if err != nil {
		return "", err
	}

	if err := p.checkNames(ctx, req.Box.Name, res); err != nil {
		return "", err
	}

	return file, nil
}

// errVolumeInUse reports a box's volume that a container besides the box's
// own uses.
var errVolumeInUse = errors.New("a volume of the box's is used by a container that is not the box's")

// checkVolumesFree refuses the box's volumes, in res, if a container besides
// the box's own uses either: podman would not remove it, and the box's other
// volume, its home, say, would be gone by then; nor is a new container of the
// box's to share it.
func (p *podmanProvider) checkVolumesFree(ctx context.Context, box *provider.Box, res *boxResources) error {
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
				"or stop it using the volume", v.name, box.Name, strings.Join(others, ", "), errVolumeInUse)
		}
	}

	return nil
}

// checkMounts checks, once the box's container id is made, that both
// volumes it mounts are the box's. podman makes a volume a container mounts
// that does not exist, unlabeled, and one removed since the create looked
// would be: the container then goes, before it is started or given a key.
func (p *podmanProvider) checkMounts(ctx context.Context, box *provider.Box, id string) error {
	n := resourceNames(box.Name)

	for _, name := range []string{n.homeVolume, n.tailscaleVolume} {
		v, err := p.engine.volume(ctx, name)
		if err != nil {
			return fmt.Errorf("looking up volume %s: %w", name, err)
		}

		if v != nil && ownedAs(v.labels, box.Name, kindVolume) {
			continue
		}

		err = fmt.Errorf("volume %s, which box %q's new container mounts, is not the box's: the box's was "+
			"removed while the box was being created, and podman, or something else, made this one in its "+
			"place, which holds nothing of the box's; the new container is removed: remove the volume with "+
			"'podman volume rm %s', and run 'codebox up %s' again", name, box.Name, name, box.Name)

		if v == nil {
			err = fmt.Errorf("volume %s, which box %q's new container mounts, is gone: it was removed while "+
				"the box was being created; the new container is removed: run 'codebox up %s' again",
				name, box.Name, box.Name)
		}

		if rmErr := p.engine.removeContainer(ctx, id); rmErr != nil {
			return errors.Join(err, fmt.Errorf("removing the new container: %w", rmErr))
		}

		delete(box.Resources, KeyContainerID)
		box.VMID = ""

		return err
	}

	return nil
}

// errForeignMount reports a box's container that mounts a volume that is not
// the box's.
var errForeignMount = errors.New("the box's container mounts a volume that is not the box's")

// boxMounts are the volumes the box's container mounts, by their names, and
// where: its home volume at the dev user's home, and its Tailscale volume
// where Tailscale keeps its state.
func boxMounts(name string) (home, tailscale mount) {
	n := resourceNames(name)

	return mount{n.homeVolume, homePath}, mount{n.tailscaleVolume, tailscalePath}
}

// checkMounted refuses c, a container labeled as the box's, unless it mounts
// both of the box's volumes, as volumes, by their names, where codebox makes
// the box's container mount them (see boxMounts). Its labels and its image
// do not tell a container restored, or copied from another, from the one
// codebox made; what it mounts does.
func checkMounted(box *provider.Box, c *container) error {
	home, tailscale := boxMounts(box.Name)

	for _, want := range []mount{home, tailscale} {
		if !slices.Contains(c.mounts, want) {
			return fmt.Errorf("container %s, labeled as box %q's, does not mount the box's volume %s at %s: %w; it "+
				"is not the box's container as codebox made it, but restored, or copied from another, and codebox "+
				"leaves it as it is: if it holds nothing you need, remove it, stopping it if it runs ('podman rm -f "+
				"%s'), then run the command again, which makes the box's container anew, on the box's volumes",
				c.name, box.Name, want.volume, want.path, errForeignMount, c.name)
		}
	}

	return nil
}

// checkResumedMounts refuses to resume the box's container, c, unless both
// volumes it mounts are the box's, as captured found them, in res, and are
// mounted where they are to be (see checkMounted). A create cut short once
// the container was made, before checkMounts removed it, leaves one that
// mounts a volume podman made in place of one of the box's removed
// meanwhile, which holds nothing of the box's.
func checkResumedMounts(box *provider.Box, c *container, res *boxResources) error {
	// What it mounts is checked first: only a volume it mounts is one to
	// remove with it.
	if err := checkMounted(box, c); err != nil {
		return err
	}

	n := resourceNames(box.Name)

	for _, v := range []struct {
		name string
		have *volume
	}{{n.homeVolume, res.homeVolume}, {n.tailscaleVolume, res.tailscaleVolume}} {
		if v.have == nil {
			return fmt.Errorf("volume %s, which box %q's container mounts, is not the box's: %w; a create cut "+
				"short leaves such a container, on a volume podman made in place of one of the box's removed "+
				"meanwhile. codebox leaves it as it is: if they hold nothing you need, remove the container, "+
				"stopping it if it runs ('podman rm -f %s'), and the volume ('podman volume rm %s'), then run the "+
				"command again", v.name, box.Name, errForeignMount, c.name, v.name)
		}
	}

	return nil
}

// ensureNetwork makes sure the box has its network, and records it: have, if
// it has one, which must keep it off the networks around it, or one created
// now, labeled labels. A network keeps the labels it was created with: podman
// does not change them, and nothing of the box's settings is read from them
// (see assemble).
func (p *podmanProvider) ensureNetwork(
	ctx context.Context, box *provider.Box, have *network, labels map[string]string,
) error {
	name := resourceNames(box.Name).network

	if have != nil {
		if err := checkNetwork(have); err != nil {
			return err
		}
	} else if err := p.createNetwork(ctx, name, labels); err != nil {
		return err
	}

	box.Resources[KeyNetwork] = name

	return nil
}

// checkBoxContainer checks the box's new container, id, mounts the box's
// volumes where it is to, and is kept off the networks around it, before it
// is started or given the key.
func (p *podmanProvider) checkBoxContainer(ctx context.Context, box *provider.Box, id string) error {
	c, err := p.engine.container(ctx, id)
	if err != nil {
		return fmt.Errorf("looking up container %s: %w", id, err)
	}

	if c == nil {
		return fmt.Errorf("container %s is gone", id)
	}

	if err := checkMounted(box, c); err != nil {
		return err
	}

	return p.checkKeptOff(ctx, box, c)
}

// checkKeptOff checks, just before the box's container c is started, or
// resumed, that it is kept off the networks around it: that it is on the
// box's network alone, without the capabilities that would let root on the
// box change its routes, and that the network, looked up afresh, is the
// box's, as codebox creates one. podman attaches a container to a network
// by its name, which another network may have taken since it was checked.
func (p *podmanProvider) checkKeptOff(ctx context.Context, box *provider.Box, c *container) error {
	name := resourceNames(box.Name).network

	if err := checkContainer(c, name); err != nil {
		return err
	}

	nw, err := p.engine.network(ctx, name)
	if err != nil {
		return fmt.Errorf("looking up network %s: %w", name, err)
	}

	switch {
	case nw == nil:
		return fmt.Errorf("network %s, which box %q's container is on, is gone: %w; 'codebox up %s "+
			"--recreate' makes the box again", name, box.Name, errUnsafeNetwork, box.Name)
	case !ownedAs(nw.labels, box.Name, kindNetwork):
		return fmt.Errorf("network %s, which box %q's container is on, is not labeled as the box's: %w",
			name, box.Name, provider.ErrNotOwned)
	}

	return checkNetwork(nw)
}

// CheckRebuild implements provider.Provider. It refuses what the create
// would, and what would stop the box's container and volumes being removed
// first, changing nothing in podman or in req.Box.
func (p *podmanProvider) CheckRebuild(ctx context.Context, req provider.Request) error {
	res, err := p.captured(ctx, req.Box)
	if err != nil {
		return err
	}

	if _, err := p.checkCreate(ctx, req, res); err != nil {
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
// else of the box res lacks, starts it and joins it to the tailnet. Each
// resource is recorded in req.Box as it is made.
func (p *podmanProvider) create(ctx context.Context, req provider.Request, res *boxResources) error {
	box := req.Box

	file, err := p.checkCreate(ctx, req, res)
	if err != nil {
		return err
	}

	if err := p.checkVolumesFree(ctx, box, res); err != nil {
		return err
	}

	n := resourceNames(box.Name)
	labels := provider.Labels(box.Name, box.Profile, nil)

	if res.network == nil {
		req.Step("Creating network")
	}

	if err := p.ensureNetwork(ctx, box, res.network, labels); err != nil {
		return err
	}

	req.Step("Building container image")

	imageID, err := p.buildImage(ctx, box, labels, file)
	if err != nil {
		return err
	}

	kept := p.removeBuilds(ctx, box, res.builds, imageID)
	box.Resources[KeyImages] = strings.Join(append(kept, imageID), " ")
	box.Resources[KeyImage], box.Resources[KeyImageID] = n.tag(imageID), imageID
	box.Image = n.tag(imageID)

	req.Step("Preparing volumes")

	if err := p.freshTailscaleVolume(ctx, box, res); err != nil {
		return err
	}

	for _, v := range []struct {
		key, name string
		have      *volume
	}{{KeyHomeVolume, n.homeVolume, res.homeVolume}, {KeyTailscaleVolume, n.tailscaleVolume, res.tailscaleVolume}} {
		if v.have == nil {
			if err := p.engine.createVolume(ctx, v.name, withKind(labels, kindVolume)); err != nil {
				return fmt.Errorf("creating volume %s: %w", v.name, err)
			}
		}

		box.Resources[v.key] = v.name
	}

	req.Step("Creating container")
	p.log.Debug("creating the box's container", "name", box.Name, "container", n.container)

	home, tailscale := boxMounts(box.Name)

	// From the image built, by its ID: the tag may have been moved since.
	id, err := p.engine.createContainer(ctx, containerSpec{
		name: n.container, hostname: n.hostname, image: imageID, network: n.network,
		labels: withKind(labels, kindContainer), capDrop: droppedCaps, mounts: []mount{home, tailscale},
	})
	if err != nil {
		return fmt.Errorf("creating container %s: %w", n.container, err)
	}

	box.Resources[KeyContainerID] = id
	box.VMID = id

	if err := p.checkMounts(ctx, box, id); err != nil {
		return err
	}

	if err := p.checkBoxContainer(ctx, box, id); err != nil {
		return err
	}

	req.Step("Starting container")

	if err := p.engine.start(ctx, id); err != nil {
		return fmt.Errorf("starting container %s: %w", n.container, err)
	}

	req.Step("Joining Tailscale")

	if err := p.join(ctx, box, id, n.hostname, req.Create.AuthKey); err != nil {
		return err
	}

	box.Status = provider.StatusUp

	return nil
}

// freshTailscaleVolume removes the box's Tailscale volume, in res, if it has
// one, for the create to make afresh: every container the box is created
// with is a new machine on the tailnet. One the box's earlier container left
// -- removed outside codebox, or by a DestroyVM cut short before the volumes
// were -- holds that container's machine: the new container would be it
// again, which codebox's readiness check takes for a machine there before
// the create, and waits past; and what reached the old container, a file
// sync session, would reach the new one. The home volume is kept.
func (p *podmanProvider) freshTailscaleVolume(ctx context.Context, box *provider.Box, res *boxResources) error {
	v := res.tailscaleVolume
	if v == nil {
		return nil
	}

	p.log.Debug("removing the box's Tailscale volume, which an earlier container left, so that the new one joins "+
		"the tailnet as a new machine", "name", box.Name, "volume", v.name)

	if err := p.engine.removeVolume(ctx, v.name); err != nil {
		return fmt.Errorf("removing volume %s, to make it afresh: %w", v.name, err)
	}

	delete(box.Resources, KeyTailscaleVolume)

	res.tailscaleVolume = nil

	return nil
}

// buildImage builds the box's image, labeled labels, from file, tags it as a
// build of the box's (see isBuild), and returns its ID. What every box has
// is built once, and reused; a build that changes nothing is the image built
// before, which has its tag already.
//
// The tag is the build's own: another image that has it was given it by
// hand, and is not taken from it (see nameTaken).
func (p *podmanProvider) buildImage(
	ctx context.Context, box *provider.Box, labels map[string]string, file string,
) (string, error) {
	p.log.Debug("building the box's image; the first build on this machine takes some minutes", "name", box.Name)

	id, err := p.engine.build(ctx, withKind(labels, kindImage), file)
	if err != nil {
		return "", fmt.Errorf("building the box's image: %w", err)
	}

	tag := resourceNames(box.Name).tag(id)

	img, err := p.engine.image(ctx, tag)

	switch {
	case err != nil:
		return "", fmt.Errorf("looking up image %s: %w", tag, err)
	case img == nil:
		if err := p.engine.tag(ctx, id, tag); err != nil {
			return "", fmt.Errorf("tagging the box's image as %s: %w", tag, err)
		}
	case img.id != id:
		return "", nameTaken("image", tag, box.Name, ownedAs(img.labels, box.Name, kindImage))
	}

	return id, nil
}

// removeBuilds removes the box's builds, of builds, but the one keep: those
// of its earlier containers, which nothing of the box's uses once a new one
// is made. One that cannot be removed -- something else uses it, say -- is
// left, with a warning, for the next rebuild, or 'rm', to remove. It returns
// the IDs of those left.
func (p *podmanProvider) removeBuilds(ctx context.Context, box *provider.Box, builds []*image, keep string) []string {
	var kept []string

	for _, img := range builds {
		if img.id == keep {
			continue
		}

		if err := p.removeBuild(ctx, box, img); err != nil {
			p.log.Warn("could not remove an earlier build of the box's image; codebox tries again at the box's "+
				"next rebuild, or 'rm'", "name", box.Name, "image", img.id, "error", err)

			kept = append(kept, img.id)
		}
	}

	return kept
}

// removeBuild removes img, a build of the box's image, as it is now, by its
// ID: its tag names whatever image was last given it, which, since img was
// found, may be another. One given tags of its own besides codebox's, as by
// a user keeping it, is only untagged, by its ID too, and kept. podman
// removes none a container uses, nor, by its ID, one given another tag
// meanwhile.
func (p *podmanProvider) removeBuild(ctx context.Context, box *provider.Box, img *image) error {
	tag := resourceNames(box.Name).tag(img.id)

	now, err := p.engine.image(ctx, img.id)

	switch {
	case err != nil:
		return fmt.Errorf("looking up image %s: %w", img.id, err)
	case now == nil || now.id != img.id:
		return nil
	}

	others := slices.DeleteFunc(slices.Clone(now.tags), func(t string) bool { return t == tag })

	switch {
	case len(others) == 0:
		return p.removeImage(ctx, box, img.id)
	case len(others) == len(now.tags):
		p.log.Info("keeping an image that was a build of the box's image: its tag is gone, and it has tags of its "+
			"own", "name", box.Name, "image", img.id, "tags", others)

		return nil
	}

	p.log.Info("untagging a build of the box's image, which has tags of its own that keep it", "name", box.Name,
		"image", tag, "tags", others)

	if err := p.engine.untag(ctx, img.id, tag); err != nil {
		return fmt.Errorf("untagging image %s: %w", img.id, err)
	}

	return nil
}

// removeImage removes the box's image ref. One removed, but not every image
// it was built from, which a container a build cut short left holds, is
// removed: what is left is said, with how to remove it.
func (p *podmanProvider) removeImage(ctx context.Context, box *provider.Box, ref string) error {
	err := p.engine.removeImage(ctx, ref)
	if !errors.Is(err, errImageParentsKept) {
		return err
	}

	p.log.Warn("removed the box's image, but not images it was built from, which containers an image build "+
		"left when it was cut short hold; 'podman ps --external' lists them, as <image>-working-container, and "+
		"'podman rm --force <id>', then 'podman image prune', removes them. codebox leaves them: it cannot tell "+
		"them from those of a build that is running", "name", box.Name, "image", ref, "error", err)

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
func (p *podmanProvider) join(ctx context.Context, box *provider.Box, id, hostname string, authKey provider.Secret) error {
	p.log.Debug("joining the box to the tailnet", "name", box.Name, "hostname", hostname)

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

	joinErr := fmt.Errorf("joining box %q to the tailnet: %s", box.Name, redact(err.Error()))
	if text := lastLines(redact(string(out)), 5); text != "" {
		joinErr = fmt.Errorf("%w: %s", joinErr, text)
	}

	if ctx.Err() != nil {
		return errors.Join(joinErr, ctx.Err())
	}

	return fmt.Errorf("%w; the auth key may be invalid, expired or awaiting approval in the Tailscale admin "+
		"console. 'codebox up %s' tries again", joinErr, box.Name)
}

func (p *podmanProvider) Down(ctx context.Context, req provider.Request) error {
	box := req.Box

	res, err := p.captured(ctx, box)
	if err != nil {
		return err
	}

	c := res.container

	switch {
	case c == nil:
		p.log.Debug("the box has no container, so there is nothing to stop", "name", box.Name)

		box.VMID, box.Status = "", provider.StatusIncomplete

		return nil

	case c.stopped():
		p.log.Debug("the box's container is already stopped", "name", box.Name)

	default:
		req.Step("Stopping container")

		// podman stops no paused container.
		if c.paused() {
			if err := p.engine.unpause(ctx, c.id); err != nil {
				return fmt.Errorf("unpausing container %s, to stop it: %w", c.name, err)
			}
		}

		p.log.Debug("stopping the box's container", "name", box.Name)

		if err := p.engine.stop(ctx, c.id); err != nil {
			return fmt.Errorf("stopping container %s: %w", c.name, err)
		}
	}

	box.Status = provider.StatusDown

	return nil
}

// DestroyVM implements provider.Provider: it removes the box's container and
// its volumes, and leaves its network and its image's builds, which keep the
// labels they were made with: a rebuild with another profile records it as
// it creates the new container (see assemble).
func (p *podmanProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	box := req.Box
	box.EnsureResources()

	res, err := p.captured(ctx, box)
	if err != nil {
		return err
	}

	return p.destroyContainer(ctx, req, res)
}

// logout takes the box's running container, c, off the tailnet -- if the
// Tailscale state it runs on is the box's: its Tailscale volume, as captured
// found it, in res, mounted where Tailscale keeps its state. A container
// restored, or copied from another, that runs on another's state is
// another's machine, which a logout would take off the tailnet; it is left
// on it, and the container removed all the same.
func (p *podmanProvider) logout(ctx context.Context, box *provider.Box, c *container, res *boxResources) {
	if _, tailscale := boxMounts(box.Name); res.tailscaleVolume == nil || !slices.Contains(c.mounts, tailscale) {
		p.log.Warn("not taking the box's container off the tailnet: it does not run on the box's Tailscale volume, "+
			"so its machine there may be another's; if it is the box's, remove it in the Tailscale admin console",
			"name", box.Name, "container", c.name, "volume", tailscale.volume)

		return
	}

	if _, err := p.engine.exec(ctx, c.id, nil, "tailscale", "logout"); err != nil {
		p.log.Warn("the box could not leave the tailnet; remove it in the Tailscale admin console",
			"name", box.Name, "error", err)
	}
}

// destroyContainer removes the box's container and its volumes, which hold
// its home directory and its identity on the tailnet, as a VM's disk does,
// and clears their records. A running box leaves the tailnet first (see
// logout), so that its name there is free for the container that replaces
// it.
func (p *podmanProvider) destroyContainer(ctx context.Context, req provider.Request, res *boxResources) error {
	box := req.Box
	if err := p.checkVolumesFree(ctx, box, res); err != nil {
		return err
	}

	if c := res.container; c != nil {
		req.Step("Deleting container")

		if c.running() {
			p.logout(ctx, box, c, res)
		}

		p.log.Debug("removing the box's container", "name", box.Name)

		if err := p.engine.removeContainer(ctx, c.id); err != nil {
			return fmt.Errorf("removing container %s: %w", c.name, err)
		}
	}

	delete(box.Resources, KeyContainerID)
	box.VMID, box.Status = "", provider.StatusIncomplete

	if res.homeVolume != nil || res.tailscaleVolume != nil {
		req.Step("Deleting volumes")
	}

	for _, v := range []struct {
		key string
		vol *volume
	}{{KeyHomeVolume, res.homeVolume}, {KeyTailscaleVolume, res.tailscaleVolume}} {
		if v.vol != nil {
			if err := p.engine.removeVolume(ctx, v.vol.name); err != nil {
				return fmt.Errorf("removing volume %s: %w", v.vol.name, err)
			}
		}

		delete(box.Resources, v.key)
	}

	return nil
}

func (p *podmanProvider) Delete(ctx context.Context, req provider.Request) error {
	box := req.Box
	box.EnsureResources()

	res, err := p.captured(ctx, box)
	if err != nil {
		return err
	}

	if err := p.destroyContainer(ctx, req, res); err != nil {
		return err
	}

	if len(res.builds) > 0 {
		req.Step("Cleaning up container images")
	}

	for _, img := range res.builds {
		if err := p.removeBuild(ctx, box, img); err != nil {
			return fmt.Errorf("removing image %s: %w", resourceNames(box.Name).tag(img.id), err)
		}

		left := slices.DeleteFunc(strings.Fields(box.Resources[KeyImages]), func(id string) bool { return id == img.id })
		box.Resources[KeyImages] = strings.Join(left, " ")
	}

	for _, k := range []string{KeyImages, KeyImage, KeyImageID} {
		delete(box.Resources, k)
	}

	box.Image = ""

	if res.network != nil {
		req.Step("Deleting network")

		if err := p.engine.removeNetwork(ctx, res.network.name); err != nil {
			return fmt.Errorf("removing network %s: %w", res.network.name, err)
		}
	}

	delete(box.Resources, KeyNetwork)

	return nil
}
