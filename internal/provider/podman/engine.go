package podman

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/plombardi89/codebox/internal/provider"
)

// engine is what runs boxes: podman, or a fake in tests. Every method that
// looks something up returns nil for what does not exist.
type engine interface {
	container(ctx context.Context, ref string) (*container, error)
	volume(ctx context.Context, name string) (*volume, error)
	image(ctx context.Context, ref string) (*image, error)
	network(ctx context.Context, name string) (*network, error)

	// containers returns every container, running or not, volumes every
	// volume, and labeledNetworks every network, labeled label, a
	// "key=value" pair, as podman lists them: a container without its
	// capabilities, and a network with its name and labels alone.
	containers(ctx context.Context, label string) ([]container, error)
	volumes(ctx context.Context, label string) ([]volume, error)
	labeledNetworks(ctx context.Context, label string) ([]network, error)

	// images returns every image with a name reference matches, as podman
	// matches it: a repository's name matches each of its tags, and '*'
	// anything but a '/'.
	images(ctx context.Context, reference string) ([]image, error)

	// networks returns every podman network.
	networks(ctx context.Context) ([]network, error)

	// info reports how podman runs containers, and connections the podman
	// services it knows.
	info(ctx context.Context) (engineInfo, error)
	connections(ctx context.Context) ([]connection, error)

	createNetwork(ctx context.Context, spec network) error

	// build builds an image from containerfile, with no build context,
	// labeled with labels, and returns its ID. The image has no name: the
	// caller tags it.
	build(ctx context.Context, labels map[string]string, containerfile string) (string, error)

	// tag gives the image id the name tag, which podman takes from any other
	// image that has it, and untag takes it from the image id, which must
	// have it.
	tag(ctx context.Context, id, tag string) error
	untag(ctx context.Context, id, tag string) error
	createVolume(ctx context.Context, name string, labels map[string]string) error

	// createContainer creates a container, without starting it, and
	// returns its ID.
	createContainer(ctx context.Context, spec containerSpec) (string, error)
	start(ctx context.Context, id string) error
	stop(ctx context.Context, id string) error
	unpause(ctx context.Context, id string) error

	// volumeUsers returns the IDs of the containers that use the volume.
	volumeUsers(ctx context.Context, name string) ([]string, error)

	// exec runs args in the running container id, with stdin, if not nil,
	// as their standard input, and returns their output.
	exec(ctx context.Context, id string, stdin io.Reader, args ...string) ([]byte, error)

	// loginState returns the state of Tailscale in the running container
	// id, once tailscaled has started and settled: "Running" once it is on
	// the tailnet, "NeedsLogin" if it has never joined, or its machine was
	// removed from the tailnet, and so on.
	loginState(ctx context.Context, id string) (string, error)

	removeContainer(ctx context.Context, id string) error
	removeVolume(ctx context.Context, name string) error

	// removeImage removes the image ref names, unless a container uses it,
	// or, named by its ID, it has more than one tag; named by a tag, one
	// that has others is only untagged.
	removeImage(ctx context.Context, ref string) error
	removeNetwork(ctx context.Context, name string) error
}

// engineInfo is how podman runs containers.
type engineInfo struct {
	// rootless is set when containers run as the user who runs podman.
	rootless bool

	// remote is set when podman is a client of a podman service, which
	// runs the containers, rather than running them itself.
	remote bool
}

// connection is a podman service podman knows.
type connection struct {
	name string

	// isDefault is set for the one podman uses, and isMachine for a podman
	// machine's.
	isDefault, isMachine bool
}

// container is a container, as an engine reports it.
type container struct {
	id, name string

	// status is podman's: "running", "exited", "created" and so on.
	status string
	labels map[string]string

	// networks are the networks it is on, and caps its effective
	// capabilities, as "CAP_NET_ADMIN" and so on.
	networks, caps []string

	// image is the ID of the image it was made from.
	image string

	// mounts are what it mounts, and where, as podman reports them: a
	// volume by its name, and anything else, a host directory say, with no
	// volume.
	mounts []mount
}

// running reports whether the container is running.
func (c *container) running() bool { return c.status == "running" }

// paused reports whether the container is paused: neither running nor
// stopped, and neither started nor stopped by podman as it is.
func (c *container) paused() bool { return c.status == "paused" }

// stopped reports whether the container is stopped, or was never started.
func (c *container) stopped() bool {
	return slices.Contains([]string{"exited", "stopped", "created", "configured", "initialized"}, c.status)
}

// volume is a named volume, as an engine reports it.
type volume struct {
	name   string
	labels map[string]string
}

// image is an image, as an engine reports it.
type image struct {
	id     string
	labels map[string]string

	// tags are the names it has, if any.
	tags []string

	// created is when it was built, as engine.images reports it.
	created time.Time
}

// network is a podman network, as an engine reports it, or as one is
// created.
type network struct {
	name, driver string
	labels       map[string]string

	// subnet is its IPv4 subnet, and gateway its address there. Containers
	// are given addresses from ipRange, as it is created, which it reports
	// as from leaseStart to leaseEnd.
	subnet, gateway, ipRange string
	leaseStart, leaseEnd     string
	ipv6                     bool
	routes                   []route
}

// route is a network's route: to destination, a CIDR range, through gateway.
type route struct {
	destination, gateway string
}

// containerSpec is how a box's container is created.
type containerSpec struct {
	name, hostname, image, network string
	labels                         map[string]string

	// capDrop are the capabilities it is created without.
	capDrop []string

	// mounts are the volumes the container mounts, by name, and where.
	mounts []mount
}

// mount is a volume mounted in a container, by its name, and where. A mount
// of something else has no volume.
type mount struct {
	volume, path string
}

// stopTimeout is how long podman gives a container's systemd to shut down
// before it kills the container.
const stopTimeout = "30"

// podmanCLI is the engine that runs the podman command.
type podmanCLI struct {
	// run runs podman with args and stdin, if not nil, and returns its
	// standard output, or an error with what it reported. A variable for
	// tests.
	run func(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error)
}

func newPodmanCLI() *podmanCLI {
	return &podmanCLI{run: runPodman}
}

// errNoPodman reports that podman is not installed: no box of the
// provider's is looked for, which is not a failed search.
var errNoPodman = fmt.Errorf("podman is not installed (to run codeboxes on this machine, install it: see "+
	"https://podman.io/docs/installation): %w", provider.ErrNotConfigured)

// runPodman runs the podman command.
func runPodman(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	bin, err := exec.LookPath("podman")
	if err != nil {
		return nil, errNoPodman
	}

	var stdout, stderr bytes.Buffer

	build := len(args) > 0 && args[0] == "build"

	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: podman, with arguments codebox builds.
	cmd.Env = podmanEnv(os.Environ(), build)
	cmd.Stdin = stdin
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if build {
		done := make(chan struct{})
		defer close(done)

		// In a process group of its own: Ctrl-C at a terminal signals the
		// whole of its foreground group, and podman, interrupted, leaves
		// what it was building with (see stopBuild). codebox stops it.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return stopBuild(cmd.Process, done) }
		cmd.WaitDelay = buildStopDelay
	}

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return stdout.Bytes(), &commandError{args: args, err: err, stderr: lastLines(stderr.String(), 20)}
	}

	return stdout.Bytes(), nil
}

// buildStopDelay is how long an interrupted build is given to stop, once the
// step it runs is ended, before podman is killed. A variable for tests.
var buildStopDelay = 30 * time.Second

// stepStopInterval is how often an interrupted build has the step it runs
// ended, until it stops: between two steps, it runs none.
const stepStopInterval = 250 * time.Millisecond

// stopBuild stops the build podman runs as proc, until done is closed: by
// ending what the step it runs runs, again and again, rather than podman.
//
// podman removes the containers a build works in when a step fails, but not
// when it is killed, nor interrupted: they stay, outside its own list of
// containers, each holding an image the build made, and 'podman image rm'
// of an image built from one fails. So it is a step that is ended, and
// podman left to fail the build, and clean up. Where there is no /proc to
// find the step's processes by -- on macOS, where podman runs builds in a
// virtual machine -- podman is killed, as it always was.
func stopBuild(proc *os.Process, done <-chan struct{}) error {
	if _, ok := descendants(proc.Pid); !ok {
		return proc.Kill()
	}

	go func() {
		tick := time.NewTicker(stepStopInterval)
		defer tick.Stop()

		for {
			pids, _ := descendants(proc.Pid)
			for _, pid := range pids {
				// One that is gone already is no matter.
				_ = syscall.Kill(pid, syscall.SIGKILL) //nolint:errcheck // See note above.
			}

			select {
			case <-done:
				return
			case <-tick.C:
			}
		}
	}()

	return nil
}

// descendants returns the processes pid started, and theirs, as /proc lists
// them, and whether it could: ok is false where there is no /proc.
func descendants(pid int) (pids []int, ok bool) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, false
	}

	children := map[int][]int{}

	for _, e := range entries {
		child, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}

		stat, err := os.ReadFile("/proc/" + e.Name() + "/stat") //nolint:gosec // G304: a process's own /proc file.
		if err != nil {
			continue
		}

		// The command's name comes before, in parentheses, and may hold
		// anything; the state follows it, then the parent's PID.
		i := bytes.LastIndexByte(stat, ')')
		if i < 0 {
			continue
		}

		fields := strings.Fields(string(stat[i+1:]))
		if len(fields) < 2 {
			continue
		}

		if parent, err := strconv.Atoi(fields[1]); err == nil {
			children[parent] = append(children[parent], child)
		}
	}

	var walk func(int)

	walk = func(p int) {
		for _, c := range children[p] {
			pids = append(pids, c)
			walk(c)
		}
	}

	walk(pid)

	return pids, true
}

// podmanEnvNames and podmanEnvPrefixes are the environment variables podman
// is run with: what it, and the tools it runs, read -- where the user's
// files and sockets are, the locale, its own settings and the registries'
// -- and nothing else. podman passes its environment into every container
// it creates when containers.conf sets env_host: the auth key a box is
// given only on its standard input, and any other credential in codebox's
// environment, would otherwise be there for an agent on the box to read.
// CONTAINER_HOST and CONTAINER_CONNECTION, which point podman elsewhere,
// are not passed either.
//
// proxyEnvNames are passed to a build alone, which fetches what every box
// has, and which passes them to its steps but keeps them out of the image.
// podman passes them into a container it creates, too, unless told not to,
// and they may hold the proxy's password; a box goes without, as a cloud
// VM does, and its services, which systemd starts with an environment of
// their own, never had them.
//
//nolint:gochecknoglobals // Effectively constants; Go has no const slices.
var (
	podmanEnvNames = []string{
		"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG", "LANGUAGE", "TZ",
		"DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "REGISTRY_AUTH_FILE", "STORAGE_DRIVER", "STORAGE_OPTS",
		"SSL_CERT_FILE", "SSL_CERT_DIR",
	}
	podmanEnvPrefixes = []string{"XDG_", "LC_", "CONTAINERS_", "BUILDAH_", "PODMAN_"}
	proxyEnvNames     = []string{"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"}
)

// podmanEnv returns of environ, codebox's environment, what podman is run
// with, and, with proxies, for a build, the proxy settings too.
func podmanEnv(environ []string, proxies bool) []string {
	return slices.DeleteFunc(slices.Clone(environ), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")

		return !slices.Contains(podmanEnvNames, name) &&
			!slices.ContainsFunc(podmanEnvPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) &&
			(!proxies || !slices.Contains(proxyEnvNames, name))
	})
}

// commandError is a podman command that failed.
type commandError struct {
	args   []string
	err    error
	stderr string
}

func (e *commandError) Error() string {
	msg := fmt.Sprintf("podman %s: %v", e.args[0], e.err)
	if e.stderr != "" {
		msg += ": " + e.stderr
	}

	return msg
}

func (e *commandError) Unwrap() error { return e.err }

// exitCode returns the exit status of the command err reports, or -1 for
// another error.
func exitCode(err error) int {
	var exited interface{ ExitCode() int }
	if errors.As(err, &exited) {
		return exited.ExitCode()
	}

	return -1
}

// lastLines returns the last n lines of s, trimmed.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}

	return strings.Join(lines, "\n")
}

// exists reports whether 'podman <kind> exists ref' finds it: it exits 1
// for what does not exist.
func (p *podmanCLI) exists(ctx context.Context, kind, ref string) (bool, error) {
	_, err := p.run(ctx, nil, kind, "exists", ref)

	switch {
	case err == nil:
		return true, nil
	case exitCode(err) == 1:
		return false, nil
	default:
		return false, err
	}
}

// inspect inspects ref, which exists, into one element of out's slice.
func (p *podmanCLI) inspect(ctx context.Context, kind, ref string, out any) error {
	data, err := p.run(ctx, nil, kind, "inspect", "--format", "json", ref)
	if err != nil {
		return err
	}

	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("reading 'podman %s inspect %s': %w", kind, ref, err)
	}

	return nil
}

func (p *podmanCLI) container(ctx context.Context, ref string) (*container, error) {
	if ok, err := p.exists(ctx, "container", ref); !ok || err != nil {
		return nil, err
	}

	var found []struct {
		ID     string `json:"Id"`
		Name   string
		State  struct{ Status string }
		Config struct {
			Labels map[string]string
		}
		NetworkSettings struct {
			Networks map[string]json.RawMessage
		}
		EffectiveCaps []string
		Image         string
		Mounts        []struct {
			Type        string
			Name        string
			Destination string
		}
	}

	if err := p.inspect(ctx, "container", ref, &found); err != nil || len(found) == 0 {
		return nil, err
	}

	c := found[0]

	mounts := make([]mount, len(c.Mounts))

	for i, m := range c.Mounts {
		mounts[i].path = m.Destination

		// A host directory's name, or an image's, is not a volume's.
		if m.Type == "volume" {
			mounts[i].volume = m.Name
		}
	}

	return &container{
		id: c.ID, name: c.Name, status: c.State.Status, labels: c.Config.Labels,
		networks: slices.Sorted(maps.Keys(c.NetworkSettings.Networks)), caps: c.EffectiveCaps, image: c.Image,
		mounts: mounts,
	}, nil
}

func (p *podmanCLI) volume(ctx context.Context, name string) (*volume, error) {
	if ok, err := p.exists(ctx, "volume", name); !ok || err != nil {
		return nil, err
	}

	var found []struct {
		Name   string
		Labels map[string]string
	}

	if err := p.inspect(ctx, "volume", name, &found); err != nil || len(found) == 0 {
		return nil, err
	}

	return &volume{name: found[0].Name, labels: found[0].Labels}, nil
}

// networkJSON is a network as 'podman network inspect' and 'podman network
// ls' report it.
type networkJSON struct {
	Name    string            `json:"name"`
	Driver  string            `json:"driver"`
	Labels  map[string]string `json:"labels"`
	IPv6    bool              `json:"ipv6_enabled"`
	Subnets []struct {
		Subnet     string `json:"subnet"`
		Gateway    string `json:"gateway"`
		LeaseRange struct {
			StartIP string `json:"start_ip"`
			EndIP   string `json:"end_ip"`
		} `json:"lease_range"`
	} `json:"subnets"`
	Routes []struct {
		Destination string `json:"destination"`
		Gateway     string `json:"gateway"`
	} `json:"routes"`
}

// toNetwork returns the network j reports. One with more than one subnet,
// which a box's never has, is an error.
func (j networkJSON) toNetwork() (*network, error) {
	n := &network{name: j.Name, driver: j.Driver, labels: j.Labels, ipv6: j.IPv6}

	if len(j.Subnets) > 1 {
		return nil, fmt.Errorf("podman network %s has more than one subnet", j.Name)
	}

	for _, s := range j.Subnets {
		n.subnet, n.gateway = s.Subnet, s.Gateway
		n.leaseStart, n.leaseEnd = s.LeaseRange.StartIP, s.LeaseRange.EndIP
	}

	for _, r := range j.Routes {
		n.routes = append(n.routes, route{destination: r.Destination, gateway: r.Gateway})
	}

	return n, nil
}

func (p *podmanCLI) network(ctx context.Context, name string) (*network, error) {
	if ok, err := p.exists(ctx, "network", name); !ok || err != nil {
		return nil, err
	}

	var found []networkJSON

	if err := p.inspect(ctx, "network", name, &found); err != nil || len(found) == 0 {
		return nil, err
	}

	return found[0].toNetwork()
}

func (p *podmanCLI) networks(ctx context.Context) ([]network, error) {
	var found []networkJSON

	if err := p.list(ctx, &found, "network", "ls", "--format", "json"); err != nil {
		return nil, err
	}

	var all []network

	for _, j := range found {
		// Only the subnets are asked of these: another network's having
		// two is not this command's business.
		for _, s := range j.Subnets {
			all = append(all, network{name: j.Name, subnet: s.Subnet})
		}
	}

	return all, nil
}

// list runs podman with args, a command that lists what it finds as JSON,
// and reads that into out, a slice.
func (p *podmanCLI) list(ctx context.Context, out any, args ...string) error {
	data, err := p.run(ctx, nil, args...)
	if err != nil {
		return err
	}

	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}

	if err := json.Unmarshal(data, out); err != nil {
		command := args
		if i := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "-") }); i >= 0 {
			command = args[:i]
		}

		return fmt.Errorf("reading 'podman %s': %w", strings.Join(command, " "), err)
	}

	return nil
}

func (p *podmanCLI) containers(ctx context.Context, label string) ([]container, error) {
	var found []struct {
		ID       string `json:"Id"`
		Names    []string
		State    string
		Labels   map[string]string
		ImageID  string
		Networks []string
	}

	if err := p.list(ctx, &found, "ps", "--all", "--filter", "label="+label, "--format", "json"); err != nil {
		return nil, err
	}

	all := make([]container, len(found))

	for i, c := range found {
		all[i] = container{
			id: c.ID, status: c.State, labels: c.Labels, image: c.ImageID,
			networks: slices.Sorted(slices.Values(c.Networks)),
		}

		if len(c.Names) > 0 {
			all[i].name = c.Names[0]
		}
	}

	return all, nil
}

func (p *podmanCLI) volumes(ctx context.Context, label string) ([]volume, error) {
	var found []struct {
		Name   string
		Labels map[string]string
	}

	if err := p.list(ctx, &found, "volume", "ls", "--filter", "label="+label, "--format", "json"); err != nil {
		return nil, err
	}

	all := make([]volume, len(found))
	for i, v := range found {
		all[i] = volume{name: v.Name, labels: v.Labels}
	}

	return all, nil
}

func (p *podmanCLI) labeledNetworks(ctx context.Context, label string) ([]network, error) {
	var found []networkJSON

	if err := p.list(ctx, &found, "network", "ls", "--filter", "label="+label, "--format", "json"); err != nil {
		return nil, err
	}

	all := make([]network, len(found))
	for i, j := range found {
		all[i] = network{name: j.Name, labels: j.Labels}
	}

	return all, nil
}

// images lists the images, once each, with every name each has: podman
// reports them as its names, and, in some releases, its tags, and lists an
// image once for each of them in others.
func (p *podmanCLI) images(ctx context.Context, reference string) ([]image, error) {
	var found []struct {
		ID       string `json:"Id"`
		Names    []string
		RepoTags []string
		Labels   map[string]string
		Created  int64
	}

	if err := p.list(ctx, &found, "images", "--filter", "reference="+reference, "--format", "json"); err != nil {
		return nil, err
	}

	var all []image

	for _, f := range found {
		i := slices.IndexFunc(all, func(img image) bool { return img.id == f.ID })
		if i < 0 {
			all = append(all, image{id: f.ID, labels: f.Labels, created: time.Unix(f.Created, 0)})
			i = len(all) - 1
		}

		for _, name := range slices.Concat(f.Names, f.RepoTags) {
			if !strings.Contains(name, "<none>") && !slices.Contains(all[i].tags, name) {
				all[i].tags = append(all[i].tags, name)
			}
		}
	}

	return all, nil
}

func (p *podmanCLI) info(ctx context.Context) (engineInfo, error) {
	data, err := p.run(ctx, nil, "info", "--format", "json")
	if err != nil {
		return engineInfo{}, err
	}

	var info struct {
		Host struct {
			ServiceIsRemote bool `json:"serviceIsRemote"`
			Security        struct {
				Rootless bool `json:"rootless"`
			} `json:"security"`
		} `json:"host"`
	}

	if err := json.Unmarshal(data, &info); err != nil {
		return engineInfo{}, fmt.Errorf("reading 'podman info': %w", err)
	}

	return engineInfo{rootless: info.Host.Security.Rootless, remote: info.Host.ServiceIsRemote}, nil
}

func (p *podmanCLI) connections(ctx context.Context) ([]connection, error) {
	data, err := p.run(ctx, nil, "system", "connection", "list", "--format", "json")
	if err != nil {
		return nil, err
	}

	var found []struct {
		Name      string
		Default   bool
		IsMachine bool
	}

	if err := json.Unmarshal(data, &found); err != nil {
		return nil, fmt.Errorf("reading 'podman system connection list': %w", err)
	}

	all := make([]connection, len(found))
	for i, c := range found {
		all[i] = connection{name: c.Name, isDefault: c.Default, isMachine: c.IsMachine}
	}

	return all, nil
}

func (p *podmanCLI) image(ctx context.Context, ref string) (*image, error) {
	if ok, err := p.exists(ctx, "image", ref); !ok || err != nil {
		return nil, err
	}

	var found []struct {
		ID       string `json:"Id"`
		Labels   map[string]string
		RepoTags []string
	}

	if err := p.inspect(ctx, "image", ref, &found); err != nil || len(found) == 0 {
		return nil, err
	}

	return &image{id: found[0].ID, labels: found[0].Labels, tags: found[0].RepoTags}, nil
}

// labelArgs returns labels as podman's --label options.
func labelArgs(labels map[string]string) []string {
	args := make([]string, 0, 2*len(labels))

	for _, k := range slices.Sorted(maps.Keys(labels)) {
		args = append(args, "--label", k+"="+labels[k])
	}

	return args
}

// build checks for a newer base image and reuses setup layers when possible.
// The unique temporary directory name invalidates the final security check
// even when the base image and profile are unchanged.
//
// podman writes the ID of the image it built to the file --iidfile names, in
// a directory of codebox's own: what it prints is the build's progress.
func (p *podmanCLI) build(ctx context.Context, labels map[string]string, containerfile string) (string, error) {
	dir, err := os.MkdirTemp("", "codebox-build-")
	if err != nil {
		return "", fmt.Errorf("making a directory for the ID of the image built: %w", err)
	}

	defer func() {
		// One left behind is in the system's temporary directory, and
		// holds nothing but an image's ID.
		_ = os.RemoveAll(dir) //nolint:errcheck // See note above.
	}()

	iidfile := filepath.Join(dir, "image-id")
	args := []string{"build", "--pull=newer", "--iidfile", iidfile, "--build-arg", "CODEBOX_SECURITY_CHECK=" + filepath.Base(dir)}
	args = append(args, labelArgs(labels)...)

	// "-" reads the Containerfile from standard input, with no context:
	// nothing of the directory codebox runs in is sent to the build.
	if _, err := p.run(ctx, strings.NewReader(containerfile), append(args, "-")...); err != nil {
		return "", err
	}

	data, err := os.ReadFile(iidfile) //nolint:gosec // G304: a file in codebox's own temporary directory.
	if err != nil {
		return "", fmt.Errorf("reading the ID of the image built: %w", err)
	}

	id := strings.TrimPrefix(strings.TrimSpace(string(data)), "sha256:")
	if !isImageID(id) {
		return "", fmt.Errorf("podman build reported %q as the ID of the image built, which is not an image ID", data)
	}

	return id, nil
}

// isImageID reports whether id is an image's ID, as podman reports it: 64
// lowercase hex digits.
func isImageID(id string) bool {
	return len(id) == 64 && strings.Trim(id, "0123456789abcdef") == ""
}

func (p *podmanCLI) tag(ctx context.Context, id, tag string) error {
	_, err := p.run(ctx, nil, "tag", id, tag)

	return err
}

func (p *podmanCLI) untag(ctx context.Context, id, tag string) error {
	_, err := p.run(ctx, nil, "untag", id, tag)

	return err
}

func (p *podmanCLI) createVolume(ctx context.Context, name string, labels map[string]string) error {
	args := append([]string{"volume", "create"}, labelArgs(labels)...)
	_, err := p.run(ctx, nil, append(args, name)...)

	return err
}

func (p *podmanCLI) createNetwork(ctx context.Context, spec network) error {
	args := append([]string{"network", "create"}, labelArgs(spec.labels)...)
	args = append(args, "--subnet", spec.subnet, "--gateway", spec.gateway, "--ip-range", spec.ipRange)

	for _, r := range spec.routes {
		args = append(args, "--route", r.destination+","+r.gateway)
	}

	_, err := p.run(ctx, nil, append(args, spec.name)...)

	return err
}

// createContainer creates the container from the image codebox has, never
// one pulled, whatever containers.conf says, and passes it no proxy
// settings.
func (p *podmanCLI) createContainer(ctx context.Context, spec containerSpec) (string, error) {
	args := []string{
		"create", "--pull=never", "--http-proxy=false",
		"--name", spec.name, "--hostname", spec.hostname, "--systemd", "always",
	}
	if spec.network != "" {
		args = append(args, "--network", spec.network)
	}

	for _, c := range spec.capDrop {
		args = append(args, "--cap-drop", c)
	}

	args = append(args, labelArgs(spec.labels)...)

	for _, m := range spec.mounts {
		args = append(args, "--volume", m.volume+":"+m.path)
	}

	out, err := p.run(ctx, nil, append(args, spec.image)...)
	if err != nil {
		return "", err
	}

	id := strings.TrimSpace(string(out))
	if id == "" {
		return "", fmt.Errorf("podman create %s reported no container ID", spec.name)
	}

	return id, nil
}

func (p *podmanCLI) start(ctx context.Context, id string) error {
	_, err := p.run(ctx, nil, "start", id)

	return err
}

func (p *podmanCLI) stop(ctx context.Context, id string) error {
	_, err := p.run(ctx, nil, "stop", "--time", stopTimeout, id)

	return err
}

func (p *podmanCLI) unpause(ctx context.Context, id string) error {
	_, err := p.run(ctx, nil, "unpause", id)

	return err
}

func (p *podmanCLI) volumeUsers(ctx context.Context, name string) ([]string, error) {
	out, err := p.run(ctx, nil, "ps", "--all", "--no-trunc", "--filter", "volume="+name, "--format", "{{.ID}}")
	if err != nil {
		return nil, err
	}

	return strings.Fields(string(out)), nil
}

func (p *podmanCLI) exec(ctx context.Context, id string, stdin io.Reader, args ...string) ([]byte, error) {
	flags := []string{"exec"}
	if stdin != nil {
		flags = append(flags, "--interactive")
	}

	return p.run(ctx, stdin, append(append(flags, id), args...)...)
}

// waitForTailscaled waits for tailscaled to listen on its socket, as it
// does once systemd has started it, for a minute at most.
const waitForTailscaled = `i=0
until [ -S /run/tailscale/tailscaled.sock ]; do
	i=$((i + 1))
	if [ "$i" -gt 60 ]; then echo "tailscaled did not start" >&2; exit 1; fi
	sleep 1
done`

// Tailscale is given tailscaleSettle to start and settle into a state,
// asked every statePoll. Variables for tests.
var (
	tailscaleSettle = time.Minute
	statePoll       = time.Second
)

// backendState returns the BackendState 'tailscale status --json' reports.
func backendState(out []byte) (string, error) {
	var status struct{ BackendState string }

	if err := json.Unmarshal(out, &status); err != nil {
		return "", fmt.Errorf("reading 'tailscale status --json': %w", err)
	}

	if status.BackendState == "" {
		return "", errors.New("'tailscale status --json' reports no state")
	}

	return status.BackendState, nil
}

func (p *podmanCLI) loginState(ctx context.Context, id string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, tailscaleSettle)
	defer cancel()

	if _, err := p.exec(ctx, id, nil, "sh", "-c", waitForTailscaled); err != nil {
		return "", fmt.Errorf("waiting for tailscaled to start: %w", err)
	}

	var last string

	for {
		// tailscale status exits non-zero in some states, which it
		// reports all the same.
		out, err := p.exec(ctx, id, nil, "tailscale", "status", "--json", "--peers=false")

		state, readErr := backendState(out)

		switch {
		case readErr == nil && state != "NoState" && state != "Starting":
			return state, nil
		case readErr == nil:
			last = state
		case ctx.Err() == nil && err == nil:
			return "", readErr
		}

		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.Canceled) {
				return "", ctx.Err()
			}

			if last != "" {
				return last, nil
			}

			return "", fmt.Errorf("asking Tailscale its state: %w", errors.Join(err, readErr, ctx.Err()))
		case <-time.After(statePoll):
		}
	}
}

func (p *podmanCLI) removeContainer(ctx context.Context, id string) error {
	_, err := p.run(ctx, nil, "rm", "--force", "--time", stopTimeout, id)

	return err
}

func (p *podmanCLI) removeVolume(ctx context.Context, name string) error {
	_, err := p.run(ctx, nil, "volume", "rm", name)

	return err
}

func (p *podmanCLI) removeNetwork(ctx context.Context, name string) error {
	_, err := p.run(ctx, nil, "network", "rm", name)

	return err
}

// errImageParentsKept reports an image removed, but not every image it was
// built from that nothing else used, which podman removes with it: one is
// held by a container outside podman's own list, which a build left when it
// was killed (see stopBuild). codebox cannot tell such a container from one
// another build is working in, and leaves it.
var errImageParentsKept = errors.New("removed the image, but not every image it was built from: a container " +
	"an image build left when it was cut short holds one")

func (p *podmanCLI) removeImage(ctx context.Context, ref string) error {
	_, err := p.run(ctx, nil, "image", "rm", ref)
	if err == nil {
		return nil
	}

	if ce, ok := errors.AsType[*commandError](err); !ok || !strings.Contains(ce.stderr, "in use by a container") {
		return err
	}

	if exists, existsErr := p.exists(ctx, "image", ref); existsErr != nil || exists {
		return err
	}

	return fmt.Errorf("%w: %w", errImageParentsKept, err)
}
