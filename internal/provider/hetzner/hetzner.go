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
	"github.com/plombardi89/codebox/internal/state"
)

// errServerNotFound is returned by getServer when the Hetzner API returns nil
// for the requested server ID.
var errServerNotFound = errors.New("server not found")

// Provider data keys persisted in Box.ProviderData.
const (
	KeyServerID = "server_id"
	KeySSHKeyID = "ssh_key_id"

	// KeyServerType and KeyLocation are what the box's server was created
	// with, reused when it is rebuilt.
	KeyServerType = "server_type"
	KeyLocation   = "location"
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
	newClient func() (*hcloud.Client, error)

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

// getServer fetches the server identified by the "server_id" entry in
// st.ProviderData, once resolve has found it.
//
// A server that has gone since is reported as errServerNotFound.
func getServer(ctx context.Context, client *hcloud.Client, st *state.Box) (*hcloud.Server, error) {
	id, err := recordedID(st, KeyServerID)
	if err != nil {
		return nil, err
	}

	server, _, err := client.Server.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("getting server %d: %w", id, err)
	}

	if server == nil {
		return nil, fmt.Errorf("server %d: %w", id, errServerNotFound)
	}

	return server, nil
}

// vmID is the identity of a server as state.Box records it: its ID, which
// Hetzner never reuses.
func vmID(server *hcloud.Server) string {
	return strconv.FormatInt(server.ID, 10)
}

// publicIPv4 returns a server's public IPv4 address, or the empty string when
// it has none.
//
// net.IP is a slice, so calling String() on an absent address yields the
// literal text "<nil>", which must not reach state.json, the generated SSH
// config, or the readiness probe.
func publicIPv4(server *hcloud.Server) string {
	if server.PublicNet.IPv4.IP == nil {
		return ""
	}

	return server.PublicNet.IPv4.IP.String()
}

// resumeServer brings the box's server to a running state.
func (h *hetznerProvider) resumeServer(
	ctx context.Context, client *hcloud.Client, st *state.Box, server *hcloud.Server,
) error {
	var err error

	st.VMID = vmID(server)

	switch server.Status {
	case hcloud.ServerStatusInitializing, hcloud.ServerStatusStarting,
		hcloud.ServerStatusStopping, hcloud.ServerStatusMigrating,
		hcloud.ServerStatusRebuilding:
		// Transient states settle on their own. Waiting is far friendlier
		// than failing a command the user will simply retry.
		h.log.Info("waiting for server to settle", "name", st.Name, "status", server.Status)

		server, err = h.waitForStableStatus(ctx, client, st)
		if err != nil {
			return err
		}
	}

	switch server.Status {
	case hcloud.ServerStatusRunning:
		h.log.Debug("server already running", "name", st.Name)
		st.SetUp(publicIPv4(server))
		h.log.Debug("server IP", "ip", st.IP)

		return nil

	case hcloud.ServerStatusOff:
		// Also reached when a server that was stopping settles: an 'up'
		// issued right after a 'down' must still start it.
		return h.powerOn(ctx, client, st, server)

	default:
		return fmt.Errorf("server is in unexpected status: %s", server.Status)
	}
}

// powerOn starts a stopped server and records its address.
func (h *hetznerProvider) powerOn(ctx context.Context, client *hcloud.Client, st *state.Box, server *hcloud.Server) error {
	h.log.Info("powering on server", "name", st.Name)

	action, _, err := client.Server.Poweron(ctx, server)
	if err != nil {
		return fmt.Errorf("powering on server: %w", err)
	}

	if err := client.Action.WaitFor(ctx, action); err != nil {
		return fmt.Errorf("waiting for power on: %w", err)
	}

	// Re-fetch: the address is assigned as part of powering on, so the
	// pre-power-on copy may not carry it yet.
	server, err = getServer(ctx, client, st)
	if err != nil {
		return err
	}

	st.SetUp(publicIPv4(server))
	h.log.Debug("server IP", "ip", st.IP)

	return nil
}

// waitForStableStatus polls until a server leaves a transient status.
func (h *hetznerProvider) waitForStableStatus(ctx context.Context, client *hcloud.Client, st *state.Box) (*hcloud.Server, error) {
	server, settled, err := h.pollServer(ctx, client, st, h.timing.statusDeadline, func(s *hcloud.Server) bool {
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

// pollServer fetches the box's server until done reports true for it or
// within has passed. It returns the last copy fetched and whether done
// reported true for it.
func (h *hetznerProvider) pollServer(
	ctx context.Context, client *hcloud.Client, st *state.Box, within time.Duration, done func(*hcloud.Server) bool,
) (*hcloud.Server, bool, error) {
	deadline := time.Now().Add(within)

	for {
		server, err := getServer(ctx, client, st)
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

func (h *hetznerProvider) Up(ctx context.Context, req provider.Request) error {
	st := req.Box
	create := !req.UserData.IsZero()

	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	res, err := h.resolve(ctx, client, req)
	if create && errors.Is(err, provider.ErrNothingFound) {
		// A create request is how a box none of whose resources exist is
		// created afresh: the records of what is gone are dropped, and the
		// box is looked for again as one that recorded nothing.
		h.log.Warn("none of the box's recorded resources exist; creating it afresh", "name", st.Name)

		for _, k := range resourceKeys {
			delete(st.ProviderData, k)
		}

		res, err = h.resolve(ctx, client, req)
	}

	if err != nil {
		return err
	}

	if res.server != nil {
		h.log.Debug("resuming the box's server", "server_id", res.server.ID)

		return h.resumeServer(ctx, client, st, res.server)
	}

	// A server deleted outside codebox must not wedge the box: its record
	// is dropped, and a new one is built.
	if id := st.ProviderData[KeyServerID]; id != "" {
		h.log.Warn("recorded server no longer exists", "name", st.Name, "server_id", id)

		delete(st.ProviderData, KeyServerID)
	}

	// No server -- create from scratch, which needs the full create request
	// the caller only builds when told to.
	if !create {
		return provider.ErrNeedsCreate
	}

	return h.create(ctx, client, req, res)
}

// create creates the box's server, and whatever else of the box res lacks.
func (h *hetznerProvider) create(ctx context.Context, client *hcloud.Client, req provider.Request, res *boxResources) error {
	st, key := req.Box, req.KeyID

	if err := checkCreate(st, res); err != nil {
		return err
	}

	settings, err := resolveSettings(ctx, client, req)
	if err != nil {
		return err
	}

	serverType, location, image := settings.serverType.Name, settings.location.Name, settings.image.Name

	st.EnsureProviderData()

	// Each resource is saved as soon as it is recorded, before anything
	// else is created, so that a create killed outright leaves its record
	// on disk -- starting with what resolve found unrecorded.
	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	sshKey, err := h.ensureSSHKey(ctx, client, st, req.SSHPublicKey, key)
	if err != nil {
		return err
	}

	st.ProviderData[KeySSHKeyID] = strconv.FormatInt(sshKey.ID, 10)

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	// Create server.
	h.log.Info("creating server", "name", st.Name, "type", serverType, "location", location, "image", image)

	// Create the firewall before the server and attach it at creation time,
	// so there is no window in which the box is reachable without one.
	// req.AllowedSSHCIDRs is empty by default, which produces a firewall with
	// no inbound rules: Hetzner then denies all inbound traffic and the box is
	// reached over Tailscale.
	fw, err := h.ensureFirewall(ctx, client, req, res.firewall, req.AllowedSSHCIDRs)
	if err != nil {
		return err
	}

	st.ProviderData[KeyFirewallID] = strconv.FormatInt(fw.ID, 10)

	result, _, err := client.Server.Create(ctx, hcloud.ServerCreateOpts{
		Name: st.Name,
		ServerType: &hcloud.ServerType{
			Name: serverType,
		},
		Location: &hcloud.Location{
			Name: location,
		},
		Image: &hcloud.Image{
			Name: image,
		},
		SSHKeys:   []*hcloud.SSHKey{sshKey},
		Firewalls: []*hcloud.ServerCreateFirewall{{Firewall: hcloud.Firewall{ID: fw.ID}}},
		UserData:  req.UserData.Reveal(),
		Labels:    provider.OwnerLabels(st.Name, key),
	})
	if err != nil {
		return fmt.Errorf("creating server: %w", err)
	}

	// Record the server the moment it exists, before waiting on anything.
	// The waits below take tens of seconds; an interrupt or a failed action
	// during them would otherwise leave a running, billed server that no
	// local record names, and whose name blocks creating a replacement.
	st.ProviderData[KeyServerID] = strconv.FormatInt(result.Server.ID, 10)
	st.VMID = vmID(result.Server)
	st.ProviderData[KeyServerType] = serverType
	st.ProviderData[KeyLocation] = location

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	// The next actions, such as starting the server, are part of creating it.
	actions := append([]*hcloud.Action{result.Action}, result.NextActions...)
	if err := client.Action.WaitFor(ctx, actions...); err != nil {
		return fmt.Errorf("waiting for server creation: %w", err)
	}

	st.SetUp(publicIPv4(result.Server))
	st.Image = image

	if st.IP == "" {
		h.log.Warn("server created without a public IPv4 address", "server_id", result.Server.ID)
	}

	h.log.Debug("server created", "server_id", result.Server.ID, "ip", st.IP)

	return nil
}

// checkCreate refuses to create the box's server among res, the box's
// resources as resolve found them, for what would make the create fail or
// do harm once it has started. Up calls it before it creates anything, and
// CheckRebuild before 'up --recreate' destroys the server.
func checkCreate(st *state.Box, res *boxResources) error {
	// Names are unique per project, so another box's server or firewall of
	// the box's name would make the create fail partway. It may be that of
	// another machine's box of the same name, and is not touched.
	if res.foreignServer {
		return fmt.Errorf(
			"a server named %q already exists in this Hetzner project but was not created for this box; "+
				"it may belong to another machine's box of the same name. Choose a different box name", st.Name)
	}

	if res.foreignFirewall {
		return fmt.Errorf(
			"a firewall named %q already exists in this Hetzner project but was not created for this box; "+
				"it may belong to another machine's box of the same name. Delete it in the Hetzner console "+
				"if it is unused, or choose a different box name", boxname.HostPrefix+st.Name)
	}

	// The server is created with the box's firewall attached, and codebox's
	// rule in it rewritten to admit what the server is created with, which
	// would change who can reach whatever else the firewall protects.
	var serverID int64
	if res.server != nil {
		serverID = res.server.ID
	}

	if res.firewall != nil {
		return provider.CheckUnshared(firewallState(res.firewall, serverID), st.Name)
	}

	return nil
}

// sshKeyByFingerprint returns the project SSH key holding publicKey, if any.
func sshKeyByFingerprint(ctx context.Context, client *hcloud.Client, publicKey string) (*hcloud.SSHKey, error) {
	fingerprint, err := md5Fingerprint(publicKey)
	if err != nil {
		return nil, err
	}

	sshKey, _, err := client.SSHKey.GetByFingerprint(ctx, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("looking up SSH key: %w", err)
	}

	return sshKey, nil
}

// ensureSSHKey returns the project SSH key holding the box's public key,
// creating it if needed.
//
// Hetzner keeps public keys unique per project, so a key with a matching
// fingerprint holds the box's own key, and is reused, even one uploaded by
// hand -- though only one codebox created is deleted with the box. A key that
// merely has the expected name holds some other public key, and is never
// reused: the server would then trust a key this machine does not have.
func (h *hetznerProvider) ensureSSHKey(
	ctx context.Context, client *hcloud.Client, st *state.Box, publicKey, key string,
) (*hcloud.SSHKey, error) {
	sshKey, err := sshKeyByFingerprint(ctx, client, publicKey)
	if err != nil {
		return nil, err
	}

	if sshKey != nil {
		h.log.Debug("reusing SSH key", "name", sshKey.Name, "ssh_key_id", sshKey.ID)
		return sshKey, nil
	}

	name := boxname.HostPrefix + st.Name

	existing, _, err := client.SSHKey.GetByName(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("looking up SSH key %s: %w", name, err)
	}

	if existing != nil {
		return nil, fmt.Errorf(
			"an SSH key named %q already exists in this Hetzner project with a different public key; "+
				"it belongs to another box of the same name or is left over from a deleted one. "+
				"Delete it in the Hetzner console if it is unused, or choose a different box name", name)
	}

	h.log.Info("creating SSH key", "name", name)

	sshKey, _, err = client.SSHKey.Create(ctx, hcloud.SSHKeyCreateOpts{
		Name:      name,
		PublicKey: publicKey,
		Labels:    provider.OwnerLabels(st.Name, key),
	})
	if err != nil {
		return nil, fmt.Errorf("creating SSH key: %w", err)
	}

	return sshKey, nil
}

func (h *hetznerProvider) Down(ctx context.Context, req provider.Request) error {
	st := req.Box

	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	res, err := h.resolve(ctx, client, req)
	if err != nil {
		return err
	}

	server := res.server
	if server == nil {
		h.log.Info("the box has no server, so there is nothing to stop", "name", st.Name)
		st.SetDown()

		return nil
	}

	// 'codebox down' is safe to repeat, so a server that is already off is
	// only recorded as such.
	if server.Status == hcloud.ServerStatusOff {
		h.log.Info("server is already off", "name", st.Name)
		st.SetDown()

		return nil
	}

	if err := h.shutDown(ctx, client, st, server); err != nil {
		return err
	}

	st.SetDown()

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
func (h *hetznerProvider) shutDown(ctx context.Context, client *hcloud.Client, st *state.Box, server *hcloud.Server) error {
	h.log.Info("shutting down server", "name", st.Name)

	grace, cancel := context.WithTimeout(ctx, h.timing.shutdownDeadline)
	defer cancel()

	off, err := h.shutDownGracefully(grace, client, st, server)

	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case off:
		return nil
	case err != nil && grace.Err() == nil:
		return err
	}

	server, err = getServer(ctx, client, st)
	if err != nil {
		return err
	}

	if server.Status == hcloud.ServerStatusOff {
		return nil
	}

	h.log.Warn("the server did not shut down in time; powering it off",
		"name", st.Name, "waited", h.timing.shutdownDeadline)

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
func (h *hetznerProvider) shutDownGracefully(
	ctx context.Context, client *hcloud.Client, st *state.Box, server *hcloud.Server,
) (bool, error) {
	action, _, err := client.Server.Shutdown(ctx, server)
	if err != nil {
		return false, fmt.Errorf("shutting down server: %w", err)
	}

	if err := client.Action.WaitFor(ctx, action); err != nil {
		return false, fmt.Errorf("waiting for shutdown: %w", err)
	}

	_, off, err := h.pollServer(ctx, client, st, h.timing.shutdownDeadline, func(s *hcloud.Server) bool {
		return s.Status == hcloud.ServerStatusOff
	})

	return off, err
}

func (h *hetznerProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	res, err := h.resolve(ctx, client, req)
	if err != nil {
		return err
	}

	return h.deleteServer(ctx, client, req.Box, res.server)
}

func (h *hetznerProvider) Delete(ctx context.Context, req provider.Request) error {
	st := req.Box

	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	res, err := h.resolve(ctx, client, req)
	if err != nil {
		return err
	}

	var serverID int64
	if res.server != nil {
		serverID = res.server.ID
	}

	if err := h.deleteServer(ctx, client, st, res.server); err != nil {
		return err
	}

	// The SSH key and firewall outlive the server. A failure to remove either
	// is returned rather than logged, so the caller keeps local state -- the
	// only record of what is left to clean up -- and a retry can finish.
	var errs []error

	if err := h.deleteSSHKey(ctx, client, st, res.sshKey, req.KeyID); err != nil {
		errs = append(errs, err)
	}

	if err := h.deleteFirewall(ctx, client, st, res.firewall, serverID); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return fmt.Errorf("cleaning up the box's remaining resources: %w", errors.Join(errs...))
	}

	return nil
}

// deleteServer deletes the box's server, if it has one, waits until it is
// gone, and clears its recorded ID so a later Up creates a new one.
func (h *hetznerProvider) deleteServer(
	ctx context.Context, client *hcloud.Client, st *state.Box, server *hcloud.Server,
) error {
	if server == nil {
		h.log.Info("no server to delete", "name", st.Name)
		delete(st.ProviderData, KeyServerID)
		st.VMID = ""

		return nil
	}

	h.log.Info("deleting server", "name", st.Name)

	result, _, err := client.Server.DeleteWithResult(ctx, server)
	if err != nil {
		return fmt.Errorf("deleting server: %w", err)
	}

	if err := client.Action.WaitFor(ctx, result.Action); err != nil {
		return fmt.Errorf("waiting for server deletion: %w", err)
	}

	// The delete action completing does not mean the name is free yet.
	// Up runs straight after DestroyVM on --recreate and creates a server
	// with the same name, which fails while the old one is still listed.
	if err := h.waitForServerGone(ctx, client, server.ID); err != nil {
		return err
	}

	delete(st.ProviderData, KeyServerID)
	st.VMID = ""

	return nil
}

// deleteSSHKey removes the box's SSH key, if it has one, and clears its
// recorded ID.
//
// Only a key codebox created for the box, labelled as such, is deleted. One
// uploaded by hand that the box reused, because it held the box's public
// key, is someone else's, and is left in place.
func (h *hetznerProvider) deleteSSHKey(
	ctx context.Context, client *hcloud.Client, st *state.Box, sshKey *hcloud.SSHKey, key string,
) error {
	switch {
	case sshKey == nil:
	case !provider.OwnedBy(sshKey.Labels, st.Name, key):
		h.log.Info("leaving the SSH key the box used, which codebox did not create", "name", sshKey.Name,
			"ssh_key_id", sshKey.ID)
	default:
		h.log.Info("deleting SSH key", "ssh_key_id", sshKey.ID)

		if _, err := client.SSHKey.Delete(ctx, sshKey); err != nil {
			return fmt.Errorf("deleting SSH key %d: %w", sshKey.ID, err)
		}
	}

	delete(st.ProviderData, KeySSHKeyID)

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

func (h *hetznerProvider) Status(ctx context.Context, req provider.Request) error {
	st := req.Box

	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	res, err := h.resolve(ctx, client, req)
	if err != nil {
		return err
	}

	server := res.server
	if server == nil {
		return fmt.Errorf("box %q has no server: %w", st.Name, provider.ErrNeedsCreate)
	}

	st.VMID = vmID(server)

	switch server.Status {
	case hcloud.ServerStatusRunning:
		st.Status = state.StatusUp
	case hcloud.ServerStatusOff:
		st.Status = state.StatusDown
	default:
		st.Status = state.StatusUnknown
	}

	if ip := publicIPv4(server); ip != "" {
		st.IP = ip
	}

	st.UpdatedAt = time.Now()

	return nil
}
