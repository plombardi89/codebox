package hetzner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
)

// errServerNotFound is returned by getServer when the server is gone.
var errServerNotFound = errors.New("server not found")

// The keys of Box.Resources that hold the IDs of the box's server and SSH
// key.
const (
	KeyServerID = "server_id"
	KeySSHKeyID = "ssh_key_id"
)

// Name is the identifier under which this provider is registered and the
// value accepted by the --provider flag.
const Name = "hetzner"

// New returns a new Hetzner provider that logs to log.
func New(log *slog.Logger) provider.Provider {
	return &hetznerProvider{
		log:       log,
		newClient: clientFromEnv,
		timing: timing{
			statusPoll:       3 * time.Second,
			statusDeadline:   5 * time.Minute,
			gonePoll:         time.Second,
			goneDeadline:     2 * time.Minute,
			shutdownDeadline: 2 * time.Minute,
		},
	}
}

// hetznerProvider implements provider.Provider using the Hetzner Cloud API.
type hetznerProvider struct {
	log *slog.Logger

	// newClient builds the API client. It is a field so tests can point the
	// provider at a fake API.
	newClient func(provider.Config) (*hcloud.Client, error)

	// timing is a field so tests can poll without waiting.
	timing timing
}

// timing holds the intervals and deadlines the provider polls with.
type timing struct {
	statusPoll     time.Duration
	statusDeadline time.Duration
	gonePoll       time.Duration
	goneDeadline   time.Duration

	// shutdownDeadline is how long a guest is given to shut down before
	// its power is cut.
	shutdownDeadline time.Duration
}

// getServer fetches the server id. A server that has gone since is
// reported as errServerNotFound.
func getServer(ctx context.Context, client *hcloud.Client, id int64) (*hcloud.Server, error) {
	server, _, err := client.Server.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("getting server %d: %w", id, err)
	}

	if server == nil {
		return nil, fmt.Errorf("server %d: %w", id, errServerNotFound)
	}

	return server, nil
}

// vmID is the identity of a server as provider.Box has it: its ID, which
// Hetzner never reuses.
func vmID(server *hcloud.Server) string {
	return strconv.FormatInt(server.ID, 10)
}

// resumeServer brings the box's server, in res, to a running state, and
// warns of any change made to its firewalls since codebox made them.
func (h *hetznerProvider) resumeServer(
	ctx context.Context, client *hcloud.Client, req provider.Request, res *boxResources,
) error {
	box, server := req.Box, res.server
	box.VMID = vmID(server)

	if drift := firewallDrift(server, res.firewall); drift != "" {
		h.log.Warn("the box's firewalls are not as codebox made them: nothing should reach the box from the "+
			"internet; undo the change in the Hetzner console", "name", box.Name, "problem", drift)
	}

	switch server.Status {
	case hcloud.ServerStatusInitializing, hcloud.ServerStatusStarting,
		hcloud.ServerStatusStopping, hcloud.ServerStatusMigrating,
		hcloud.ServerStatusRebuilding:
		// Transient states settle on their own. Waiting is far friendlier
		// than failing a command the user will simply retry.
		req.Step("Waiting for virtual machine")
		h.log.Debug("waiting for server to settle", "name", box.Name, "status", server.Status)

		var err error

		if server, err = h.waitForStableStatus(ctx, client, server.ID); err != nil {
			return err
		}

		// The wait took a while: the server is started only if it is
		// still the box's, and still as the flags ask -- a rebuild or a
		// migration may have changed it.
		if !provider.OwnedBy(server.Labels, box.Name) {
			return fmt.Errorf("server %d of box %q is no longer labeled as the box's: %w; not starting it",
				server.ID, box.Name, provider.ErrNotOwned)
		}

		if err := checkResume(req, server); err != nil {
			return err
		}
	}

	switch server.Status {
	case hcloud.ServerStatusRunning:
		h.log.Debug("server already running", "name", box.Name)

	case hcloud.ServerStatusOff:
		// Also reached when a server that was stopping settles: an 'up'
		// issued right after a 'down' must still start it.
		req.Step("Starting virtual machine")

		if err := h.powerOn(ctx, client, box, server); err != nil {
			return err
		}

	default:
		return fmt.Errorf("server is in unexpected status: %s", server.Status)
	}

	box.Status = provider.StatusUp

	return nil
}

// powerOn starts a stopped server.
func (h *hetznerProvider) powerOn(ctx context.Context, client *hcloud.Client, box *provider.Box, server *hcloud.Server) error {
	h.log.Debug("powering on server", "name", box.Name)

	action, _, err := client.Server.Poweron(ctx, server)
	if err != nil {
		return fmt.Errorf("powering on server: %w", err)
	}

	if err := client.Action.WaitFor(ctx, action); err != nil {
		return fmt.Errorf("waiting for power on: %w", err)
	}

	return nil
}

// waitForStableStatus polls until a server leaves a transient status.
func (h *hetznerProvider) waitForStableStatus(ctx context.Context, client *hcloud.Client, id int64) (*hcloud.Server, error) {
	server, settled, err := h.pollServer(ctx, client, id, h.timing.statusDeadline, func(s *hcloud.Server) bool {
		return s.Status == hcloud.ServerStatusRunning || s.Status == hcloud.ServerStatusOff
	})
	if err != nil {
		return nil, err
	}

	if !settled {
		return nil, fmt.Errorf("server stuck in status %s after %s", server.Status, h.timing.statusDeadline)
	}

	return server, nil
}

// pollServer fetches the server id until done reports true for it or within
// has passed. It returns the last copy fetched and whether done reported true
// for it.
func (h *hetznerProvider) pollServer(
	ctx context.Context, client *hcloud.Client, id int64, within time.Duration, done func(*hcloud.Server) bool,
) (*hcloud.Server, bool, error) {
	deadline := time.Now().Add(within)

	for {
		server, err := getServer(ctx, client, id)
		if err != nil {
			return nil, false, err
		}

		if done(server) {
			return server, true, nil
		}

		if time.Now().After(deadline) {
			return server, false, nil
		}

		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-time.After(h.timing.statusPoll):
		}
	}
}

// open creates a client and rechecks the resources Find recorded for box
// before a lifecycle operation acts on them.
func (h *hetznerProvider) open(ctx context.Context, req provider.Request) (*hcloud.Client, *boxResources, error) {
	client, err := h.newClient(req.Config)
	if err != nil {
		return nil, nil, err
	}

	res, err := captured(ctx, client, req.Box)

	return client, res, err
}

func (h *hetznerProvider) Up(ctx context.Context, req provider.Request) error {
	box := req.Box
	box.EnsureResources()

	client, res, err := h.open(ctx, req)
	if err != nil {
		return err
	}

	if res.server != nil {
		if err := checkResume(req, res.server); err != nil {
			return err
		}

		h.log.Debug("resuming the box's server", "server_id", res.server.ID)

		return h.resumeServer(ctx, client, req, res)
	}

	// A server deleted outside codebox must not wedge the box: a new one
	// is built.
	if id := box.Resources[KeyServerID]; id != "" {
		h.log.Warn("the box's server no longer exists", "name", box.Name, "server_id", id)

		delete(box.Resources, KeyServerID)
	}

	box.VMID = ""

	return h.create(ctx, client, req, res)
}

// create creates the box's server, and whatever else of the box res lacks.
func (h *hetznerProvider) create(ctx context.Context, client *hcloud.Client, req provider.Request, res *boxResources) error {
	box := req.Box

	settings, err := resolveSettings(ctx, client, req)
	if err != nil {
		return err
	}

	if err := checkCreate(ctx, client, box, res); err != nil {
		return err
	}

	serverType, location, image := settings.serverType.Name, settings.location.Name, settings.image.Name
	labels := boxLabels(box, serverType, location)

	h.log.Debug("creating the box's server", "name", box.Name, "type", serverType, "location", location,
		"image", image, "settings_from", settingsSource(req))

	// What survives of the box says what it is created with, from the
	// start.
	if err := relabel(ctx, client, res, labels); err != nil {
		return err
	}

	if res.sshKey == nil {
		req.Step("Creating SSH key")
	}

	sshKey, err := h.ensureSSHKey(ctx, client, box, res.sshKey, labels)
	if err != nil {
		return err
	}

	// Create the firewall before the server and attach it at creation time,
	// so there is no window in which the box is reachable without one.
	if res.firewall == nil {
		req.Step("Creating firewall")
	}

	fw, err := h.ensureFirewall(ctx, client, box, res.firewall, labels)
	if err != nil {
		return err
	}

	req.Step("Creating virtual machine")

	result, _, err := client.Server.Create(ctx, hcloud.ServerCreateOpts{
		Name:       box.Name,
		ServerType: &hcloud.ServerType{Name: serverType},
		Location:   &hcloud.Location{Name: location},
		Image:      &hcloud.Image{Name: image},
		SSHKeys:    []*hcloud.SSHKey{sshKey},
		Firewalls:  []*hcloud.ServerCreateFirewall{{Firewall: hcloud.Firewall{ID: fw.ID}}},
		UserData:   settings.userData.Reveal(),
		Labels:     labels,
	})
	if err != nil {
		return fmt.Errorf("creating server: %w", err)
	}

	box.Resources[KeyServerID] = strconv.FormatInt(result.Server.ID, 10)
	box.Resources[KeyServerType] = serverType
	box.Resources[KeyLocation] = location
	box.VMID = vmID(result.Server)
	box.Image = image

	// The next actions, such as starting the server, are part of creating it.
	actions := append([]*hcloud.Action{result.Action}, result.NextActions...)
	if err := client.Action.WaitFor(ctx, actions...); err != nil {
		return fmt.Errorf("waiting for server creation: %w", err)
	}

	box.Status = provider.StatusUp

	h.log.Debug("server created", "server_id", result.Server.ID)

	// The project may apply firewalls of its own to servers it creates, by
	// a label selector, say, and the box's may have been changed meanwhile:
	// both are read again.
	server, err := getServer(ctx, client, result.Server.ID)
	if err != nil {
		return err
	}

	if fw, _, err = client.Firewall.GetByID(ctx, fw.ID); err != nil {
		return fmt.Errorf("looking up the box's firewall: %w", err)
	}

	if drift := firewallDrift(server, fw); drift != "" {
		h.log.Warn("the box's firewalls are not as codebox made them: nothing should reach the box from the "+
			"internet; undo the change in the Hetzner console", "name", box.Name, "problem", drift)
	}

	return nil
}

// checkResume refuses to start server, the server of req's box, with a
// server type, location or image given explicitly that is not the server's:
// they apply only when a server is created, and starting it would ignore
// them.
func checkResume(req provider.Request, server *hcloud.Server) error {
	cfg, ok := req.Config.(*Config)
	if !ok {
		return fmt.Errorf("hetzner: unexpected config type %T", req.Config)
	}

	var serverType, location, image string

	if server.ServerType != nil {
		serverType = server.ServerType.Name
	}

	if server.Location != nil {
		location = server.Location.Name
	}

	if server.Image != nil {
		image = server.Image.Name
	}

	for _, f := range []struct {
		flag, value, have string
		set               bool
	}{
		{"hetzner-server-type", cfg.ServerType, serverType, cfg.ServerTypeSet},
		{"hetzner-location", cfg.Location, location, cfg.LocationSet},
		{"hetzner-image", cfg.Image, image, cfg.ImageSet},
	} {
		if f.set && f.value != f.have {
			have := f.have
			if have == "" {
				have = "one codebox cannot tell"
			}

			return fmt.Errorf("--%s applies only when a box's server is created, and %q's has %s; add --recreate "+
				"to the command to rebuild the box with %s", f.flag, req.Box.Name, have, f.value)
		}
	}

	return nil
}

// settingsSource says where the settings of req's create come from, for the
// log: the flags, or what the box was created with, as its labels say.
func settingsSource(req provider.Request) string {
	cfg, ok := req.Config.(*Config)

	switch {
	case !ok:
		return ""
	case req.Box.Resources[KeyServerType] == "" && req.Box.Resources[KeyLocation] == "":
		return "flags"
	case cfg.ServerTypeSet || cfg.LocationSet:
		return "the box's labels, and flags"
	default:
		return "the box's labels"
	}
}

// checkCreate refuses to create the server of box among res, the box's
// resources as captured found them, for what would make the create fail or
// do harm once it has started: a resource of another's with a name the
// box's need, or a firewall of the box's that is not as codebox made it. Up
// calls it before it creates anything, and CheckRebuild before 'up
// --recreate' destroys the server.
func checkCreate(ctx context.Context, client *hcloud.Client, box *provider.Box, res *boxResources) error {
	if err := checkNames(ctx, client, box.Name, res); err != nil {
		return err
	}

	// The server is created with the box's firewall attached, which must
	// deny everything, and protect nothing else.
	var serverID int64
	if res.server != nil {
		serverID = res.server.ID
	}

	if res.firewall != nil {
		return checkFirewall(res.firewall, serverID, box.Name)
	}

	return nil
}

// ensureSSHKey returns key, the box's SSH key, creating it, with labels, if
// it is nil.
//
// Nothing logs in to the box with a key: the key is a throwaway, whose
// private half is never kept, uploaded only so that Hetzner sets no root
// password on the server, and mails none. The password is reset through the
// API, for the web console, when the box cannot be reached otherwise.
func (h *hetznerProvider) ensureSSHKey(
	ctx context.Context, client *hcloud.Client, box *provider.Box, key *hcloud.SSHKey, labels map[string]string,
) (*hcloud.SSHKey, error) {
	if key != nil {
		return key, nil
	}

	pub, err := provider.ThrowawayKey(box.Name)
	if err != nil {
		return nil, err
	}

	name := boxname.HostPrefix + box.Name
	h.log.Debug("creating SSH key", "name", name)

	key, _, err = client.SSHKey.Create(ctx, hcloud.SSHKeyCreateOpts{Name: name, PublicKey: pub, Labels: labels})
	if err != nil {
		return nil, fmt.Errorf("creating SSH key: %w", err)
	}

	box.Resources[KeySSHKeyID] = strconv.FormatInt(key.ID, 10)

	return key, nil
}

func (h *hetznerProvider) Down(ctx context.Context, req provider.Request) error {
	box := req.Box

	client, res, err := h.open(ctx, req)
	if err != nil {
		return err
	}

	server := res.server
	if server == nil {
		h.log.Debug("the box has no server, so there is nothing to stop", "name", box.Name)

		box.VMID, box.Status = "", provider.StatusIncomplete

		return nil
	}

	// 'codebox down' is safe to repeat, so a server that is already off is
	// only reported as such.
	if server.Status == hcloud.ServerStatusOff {
		h.log.Debug("server is already off", "name", box.Name)
	} else {
		req.Step("Stopping virtual machine")

		if err := h.shutDown(ctx, client, box, server); err != nil {
			return err
		}
	}

	box.Status = provider.StatusDown

	return nil
}

// shutDown stops a server, asking its guest to shut down first.
//
// Powering a server off cuts its power, losing whatever the guest had not
// yet written to disk. A shutdown sends the guest an ACPI request instead,
// and its action completes once the request is delivered, not once the guest
// has stopped -- so the server's status is polled until it is off. A guest
// that does not stop in time, hung or ignoring ACPI, has its power cut after
// all, so that the box is stopped when 'down' returns.
//
// The time the guest is given covers the whole of that: the wait for the
// shutdown action, which polls until it completes, as much as the wait for
// the server to be off. When it is over the server is read again, since the
// guest may have stopped just then. The caller's own cancellation is not the
// time running out, and stops 'down' without cutting the power.
func (h *hetznerProvider) shutDown(ctx context.Context, client *hcloud.Client, box *provider.Box, server *hcloud.Server) error {
	h.log.Debug("shutting down server", "name", box.Name)

	grace, cancel := context.WithTimeout(ctx, h.timing.shutdownDeadline)
	defer cancel()

	off, err := h.shutDownGracefully(grace, client, server)

	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case off:
		return nil
	case err != nil && grace.Err() == nil:
		return err
	}

	server, err = getServer(ctx, client, server.ID)
	if err != nil {
		return err
	}

	if server.Status == hcloud.ServerStatusOff {
		return nil
	}

	// The wait took a while: the server's power is cut only if it is still
	// the box's.
	if !provider.OwnedBy(server.Labels, box.Name) {
		return fmt.Errorf("server %d of box %q is no longer labeled as the box's: %w; not powering it off",
			server.ID, box.Name, provider.ErrNotOwned)
	}

	h.log.Warn("the server did not shut down in time; powering it off",
		"name", box.Name, "waited", h.timing.shutdownDeadline)

	action, _, err := client.Server.Poweroff(ctx, server)
	if err != nil {
		return fmt.Errorf("powering off server: %w", err)
	}

	if err := client.Action.WaitFor(ctx, action); err != nil {
		return fmt.Errorf("waiting for power off: %w", err)
	}

	return nil
}

// shutDownGracefully asks a server's guest to shut down, and waits until ctx
// is done for the server to be off, reporting whether it is.
func (h *hetznerProvider) shutDownGracefully(ctx context.Context, client *hcloud.Client, server *hcloud.Server) (bool, error) {
	action, _, err := client.Server.Shutdown(ctx, server)
	if err != nil {
		return false, fmt.Errorf("shutting down server: %w", err)
	}

	if err := client.Action.WaitFor(ctx, action); err != nil {
		return false, fmt.Errorf("waiting for shutdown: %w", err)
	}

	_, off, err := h.pollServer(ctx, client, server.ID, h.timing.shutdownDeadline, func(s *hcloud.Server) bool {
		return s.Status == hcloud.ServerStatusOff
	})

	return off, err
}

// DestroyVM implements provider.Provider. What survives of the box is first
// labeled with the settings and profile req has, which are those a rebuild
// creates the server with, so that one cut short once the server is gone is
// finished with them.
//
// Nothing is destroyed if the rebuild's create would refuse, as
// CheckRebuild found it would not: what it checks may have changed since,
// while the user was asked to confirm, and the disk would be gone for a
// server that is not then created.
func (h *hetznerProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	box := req.Box
	box.EnsureResources()

	cfg, ok := req.Config.(*Config)
	if !ok {
		return fmt.Errorf("hetzner: unexpected config type %T", req.Config)
	}

	client, res, err := h.open(ctx, req)
	if err != nil {
		return err
	}

	if err := checkCreate(ctx, client, box, res); err != nil {
		return err
	}

	serverType, location, _ := settingsFor(cfg, box)
	if err := relabel(ctx, client, res, boxLabels(box, serverType, location)); err != nil {
		return err
	}

	if res.server != nil {
		req.Step("Deleting virtual machine and disk")
	}

	if err := h.deleteServer(ctx, client, box, res.server); err != nil {
		return err
	}

	box.Resources[KeyServerType], box.Resources[KeyLocation] = serverType, location

	return nil
}

func (h *hetznerProvider) Delete(ctx context.Context, req provider.Request) error {
	box := req.Box

	client, res, err := h.open(ctx, req)
	if err != nil {
		return err
	}

	var serverID int64

	if res.server != nil {
		req.Step("Deleting virtual machine")

		serverID = res.server.ID
	}

	if err := h.deleteServer(ctx, client, box, res.server); err != nil {
		return err
	}

	// The SSH key and firewall outlive the server. A failure to remove
	// either is returned rather than logged, so the user knows the box is
	// not gone, and 'rm' again finishes it.
	if res.sshKey != nil || res.firewall != nil {
		req.Step("Cleaning up remaining resources")
	}

	var errs []error

	if err := h.deleteSSHKey(ctx, client, box, res.sshKey); err != nil {
		errs = append(errs, err)
	}

	if err := h.deleteFirewall(ctx, client, box, res.firewall, serverID); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return fmt.Errorf("cleaning up the box's remaining resources: %w", errors.Join(errs...))
	}

	return nil
}

// deleteServer deletes the box's server, if it has one, waits until it is
// gone, and clears it from box.
func (h *hetznerProvider) deleteServer(
	ctx context.Context, client *hcloud.Client, box *provider.Box, server *hcloud.Server,
) error {
	if server == nil {
		h.log.Debug("no server to delete", "name", box.Name)
	} else {
		h.log.Debug("deleting server", "name", box.Name)

		result, _, err := client.Server.DeleteWithResult(ctx, server)
		if err != nil {
			return fmt.Errorf("deleting server: %w", err)
		}

		if err := client.Action.WaitFor(ctx, result.Action); err != nil {
			return fmt.Errorf("waiting for server deletion: %w", err)
		}

		// The delete action completing does not mean the name is free
		// yet. Up runs straight after DestroyVM on --recreate and creates
		// a server with the same name, which fails while the old one is
		// still listed.
		if err := h.waitForServerGone(ctx, client, server.ID); err != nil {
			return err
		}
	}

	delete(box.Resources, KeyServerID)
	box.VMID, box.Status = "", provider.StatusIncomplete

	return nil
}

// deleteSSHKey removes the box's SSH key, if it has one, and clears it from
// box. It is read again first, and must still be the box's: deleting the
// server before it took a while.
func (h *hetznerProvider) deleteSSHKey(
	ctx context.Context, client *hcloud.Client, box *provider.Box, sshKey *hcloud.SSHKey,
) error {
	if sshKey != nil {
		current, _, err := client.SSHKey.GetByID(ctx, sshKey.ID)

		switch {
		case err != nil:
			return fmt.Errorf("looking up SSH key %s: %w", sshKey.Name, err)
		case current == nil:
		case !provider.OwnedBy(current.Labels, box.Name):
			return fmt.Errorf("SSH key %s of box %q is no longer labeled as the box's: %w; not deleting it",
				sshKey.Name, box.Name, provider.ErrNotOwned)
		default:
			h.log.Debug("deleting SSH key", "ssh_key_id", sshKey.ID)

			if _, err := client.SSHKey.Delete(ctx, current); err != nil {
				return fmt.Errorf("deleting SSH key %d: %w", sshKey.ID, err)
			}
		}
	}

	delete(box.Resources, KeySSHKeyID)

	return nil
}

// waitForServerGone polls until a deleted server disappears from the API, or
// its deadline passes.
func (h *hetznerProvider) waitForServerGone(ctx context.Context, client *hcloud.Client, serverID int64) error {
	deadline := time.Now().Add(h.timing.goneDeadline)

	for {
		// GetByID reports a server that no longer exists as nil, so any
		// error is a real failure and must not be mistaken for deletion.
		s, _, err := client.Server.GetByID(ctx, serverID)
		if err != nil {
			return fmt.Errorf("waiting for server %d to be deleted: %w", serverID, err)
		}

		if s == nil {
			return nil
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("server %d still present %s after deletion was requested", serverID, h.timing.goneDeadline)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(h.timing.gonePoll):
		}
	}
}
