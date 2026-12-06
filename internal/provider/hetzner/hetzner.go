package hetzner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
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
// st.ProviderData.
//
// A box with no recorded server is reported as errServerNotFound, the same as
// one whose server has been deleted: in both cases there is no server to act
// on, and cleanup of the box's other resources must still proceed.
func getServer(ctx context.Context, client *hcloud.Client, st *state.Box) (*hcloud.Server, error) {
	id, err := recordedID(st, KeyServerID)
	if err != nil {
		return nil, err
	}

	if id == 0 {
		return nil, fmt.Errorf("box %q has no server recorded: %w", st.Name, errServerNotFound)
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

// findServer fetches the box's server like getServer, but does not report a
// recorded server as deleted when checkProject finds the box in no project
// this token can see.
func findServer(ctx context.Context, client *hcloud.Client, st *state.Box) (*hcloud.Server, error) {
	server, err := getServer(ctx, client, st)
	if !errors.Is(err, errServerNotFound) {
		return server, err
	}

	if projectErr := checkProject(ctx, client, st); projectErr != nil {
		return nil, projectErr
	}

	return nil, err
}

// checkProject is called when the box's recorded server is not found, and
// returns an error if none of the box's other recorded resources is found
// either.
//
// Hetzner tokens are scoped to one project, and in any other project every
// lookup by ID finds nothing. A server deleted in the console leaves the
// box's SSH key and firewall behind; a token for the wrong project finds none
// of them. Treating that as "the server is gone" would create a duplicate VM,
// or have 'rm' forget one that is still running and billed, so the error says
// how to proceed deliberately. A box with only its server recorded has
// nothing to tell the two cases apart by, and is taken at its word.
func checkProject(ctx context.Context, client *hcloud.Client, st *state.Box) error {
	serverID := recordedServerID(st)
	if serverID == 0 {
		return nil
	}

	recorded := []string{fmt.Sprintf("server %d", serverID)}

	for _, r := range []struct {
		key, what string
		exists    func(id int64) (bool, error)
	}{
		{KeySSHKeyID, "SSH key", func(id int64) (bool, error) {
			key, _, err := client.SSHKey.GetByID(ctx, id)
			return key != nil, err
		}},
		{KeyFirewallID, "firewall", func(id int64) (bool, error) {
			fw, _, err := client.Firewall.GetByID(ctx, id)
			return fw != nil, err
		}},
	} {
		id, err := recordedID(st, r.key)
		if err != nil {
			return err
		}

		if id == 0 {
			continue
		}

		found, err := r.exists(id)
		if err != nil {
			return fmt.Errorf("looking up %s %d: %w", r.what, id, err)
		}

		if found {
			return nil
		}

		recorded = append(recorded, fmt.Sprintf("%s %d", r.what, id))
	}

	if len(recorded) == 1 {
		return nil
	}

	return fmt.Errorf(
		"none of the resources recorded for box %q (%s) exist in this Hetzner project, so HCLOUD_TOKEN "+
			"may be a token for a different project; if so, set it to a token for the box's project. "+
			"If the resources really are gone, run 'codebox up %s --recreate' to create the box afresh, "+
			"or 'codebox rm %s --forget' to drop its local state",
		st.Name, strings.Join(recorded, ", "), st.Name, st.Name)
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

// resumeServer brings an existing server to a running state.
//
// It returns errServerNotFound if the server has disappeared, so the caller
// can fall through and recreate it -- unless the rest of the box cannot be
// found either, which findServer reports instead.
func (h *hetznerProvider) resumeServer(ctx context.Context, client *hcloud.Client, st *state.Box) error {
	server, err := findServer(ctx, client, st)
	if err != nil {
		return err
	}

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

// settingsFor resolves what to create a box's server with.
//
// A server rebuilt -- by --recreate, or after it was deleted out of band --
// keeps the type and location it was created with unless others are given
// explicitly, so a box created with --hetzner-location fsn1 is not moved to
// the default location. The image follows the flags, so a rebuild picks up a
// newer default.
func settingsFor(cfg *Config, st *state.Box) (serverType, location, image string) {
	serverType, location, image = cfg.ServerType, cfg.Location, cfg.Image

	if rec := st.ProviderData[KeyServerType]; rec != "" && !cfg.ServerTypeSet {
		serverType = rec
	}

	if rec := st.ProviderData[KeyLocation]; rec != "" && !cfg.LocationSet {
		location = rec
	}

	return serverType, location, image
}

func (h *hetznerProvider) Up(ctx context.Context, req provider.Request) error {
	st := req.Box

	key, err := provider.RequireKeyID(req)
	if err != nil {
		return err
	}

	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	// If a server already exists, handle idempotently.
	if _, ok := st.ProviderData[KeyServerID]; ok {
		h.log.Debug("server ID found in state", "server_id", st.ProviderData[KeyServerID])

		err := h.resumeServer(ctx, client, st)
		if err == nil {
			return nil
		}

		// A server deleted outside codebox (console, or a previous Delete
		// that left the ID behind) must not wedge the box permanently.
		// Fall through and build a new one.
		if !errors.Is(err, errServerNotFound) {
			return fmt.Errorf("fetching existing server: %w", err)
		}

		h.log.Warn("recorded server no longer exists; creating a replacement",
			"name", st.Name, "server_id", st.ProviderData[KeyServerID])

		delete(st.ProviderData, KeyServerID)
	}

	// No existing server -- create from scratch, which needs the full create
	// request the caller only builds when told to.
	if req.UserData.IsZero() {
		return provider.ErrNeedsCreate
	}

	cfg, ok := req.Config.(*Config)
	if !ok {
		return fmt.Errorf("hetzner: unexpected config type %T", req.Config)
	}

	serverType, location, image := settingsFor(cfg, st)

	st.EnsureProviderData()

	// A server with this name may already exist if an earlier create was
	// interrupted after the server was made but before its ID was saved.
	adopted, err := h.adoptServer(ctx, client, st, key)
	if err != nil {
		return err
	}

	if adopted {
		// Whatever kept the server's ID from being saved kept its SSH key's
		// and firewall's too.
		if err := h.findUnrecorded(ctx, client, req); err != nil {
			return err
		}

		return h.resumeServer(ctx, client, st)
	}

	sshKey, err := h.ensureSSHKey(ctx, client, st, req.SSHPublicKey, key)
	if err != nil {
		return err
	}

	st.ProviderData[KeySSHKeyID] = strconv.FormatInt(sshKey.ID, 10)

	// Create server.
	h.log.Info("creating server", "name", st.Name, "type", serverType, "location", location, "image", image)

	// Create the firewall before the server and attach it at creation time,
	// so there is no window in which the box is reachable without one.
	// req.AllowedSSHCIDRs is empty by default, which produces a firewall with
	// no inbound rules: Hetzner then denies all inbound traffic and the box is
	// reached over Tailscale.
	fw, err := h.findFirewall(ctx, client, st, key)
	if err != nil {
		return err
	}

	fw, err = h.ensureFirewall(ctx, client, st, fw, req.AllowedSSHCIDRs, key)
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
	st.ProviderData[KeyServerType] = serverType
	st.ProviderData[KeyLocation] = location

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

// adoptServer looks for an existing server named after the box and records
// it if its labels show it was created for this box's key pair.
//
// Server names are unique per project, so creating one while a server of the
// same name exists fails. Adopting our own covers an interrupted create; a
// server of the same name that is not ours is reported rather than touched.
func (h *hetznerProvider) adoptServer(ctx context.Context, client *hcloud.Client, st *state.Box, key string) (bool, error) {
	server, owned, err := serverByName(ctx, client, st, key)
	if err != nil || server == nil {
		return false, err
	}

	if !owned {
		return false, fmt.Errorf(
			"a server named %q already exists in this Hetzner project but was not created for this box; "+
				"it may belong to another machine's box of the same name. Choose a different box name", st.Name)
	}

	h.log.Warn("adopting an existing server created for this box", "name", st.Name, "server_id", server.ID)
	st.ProviderData[KeyServerID] = strconv.FormatInt(server.ID, 10)

	return true, nil
}

// serverByName returns the server named after the box, if any, and whether
// its labels show it was created for the box's key pair.
func serverByName(ctx context.Context, client *hcloud.Client, st *state.Box, key string) (*hcloud.Server, bool, error) {
	server, _, err := client.Server.GetByName(ctx, st.Name)
	if err != nil {
		return nil, false, fmt.Errorf("looking up a server named %q: %w", st.Name, err)
	}

	return server, server != nil && provider.OwnedBy(server.Labels, st.Name, key), nil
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
// fingerprint is this box's own key. A key that merely has the expected name
// holds some other public key, and is never reused: the server would then
// trust a key this machine does not have.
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

	if _, err := provider.RequireKeyID(req); err != nil {
		return err
	}

	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	server, err := findServer(ctx, client, st)
	if err != nil {
		if errors.Is(err, errServerNotFound) {
			h.log.Info("server already gone, skipping shutdown", "name", st.Name)
			st.SetDown()

			return nil
		}

		return fmt.Errorf("fetching server for shutdown: %w", err)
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
func (h *hetznerProvider) shutDown(ctx context.Context, client *hcloud.Client, st *state.Box, server *hcloud.Server) error {
	h.log.Info("shutting down server", "name", st.Name)

	action, _, err := client.Server.Shutdown(ctx, server)
	if err != nil {
		return fmt.Errorf("shutting down server: %w", err)
	}

	if err := client.Action.WaitFor(ctx, action); err != nil {
		return fmt.Errorf("waiting for shutdown: %w", err)
	}

	_, off, err := h.pollServer(ctx, client, st, h.timing.shutdownDeadline, func(s *hcloud.Server) bool {
		return s.Status == hcloud.ServerStatusOff
	})
	if err != nil || off {
		return err
	}

	h.log.Warn("the server did not shut down in time; powering it off",
		"name", st.Name, "waited", h.timing.shutdownDeadline)

	action, _, err = client.Server.Poweroff(ctx, server)
	if err != nil {
		return fmt.Errorf("powering off server: %w", err)
	}

	if err := client.Action.WaitFor(ctx, action); err != nil {
		return fmt.Errorf("waiting for power off: %w", err)
	}

	return nil
}

func (h *hetznerProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	if _, err := provider.RequireKeyID(req); err != nil {
		return err
	}

	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	// No checkProject: 'up --recreate' is how a box is deliberately built
	// afresh when none of its recorded resources can be found.
	return h.deleteServer(ctx, client, req.Box, getServer)
}

func (h *hetznerProvider) Delete(ctx context.Context, req provider.Request) error {
	st := req.Box

	if _, err := provider.RequireKeyID(req); err != nil {
		return err
	}

	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	if err := h.findUnrecorded(ctx, client, req); err != nil {
		return err
	}

	serverID := recordedServerID(st)

	if err := h.deleteServer(ctx, client, st, findServer); err != nil {
		return err
	}

	// The SSH key and firewall outlive the server. A failure to remove either
	// is returned rather than logged, so the caller keeps local state -- the
	// only record of what is left to clean up -- and a retry can finish.
	var errs []error

	if err := h.deleteSSHKey(ctx, client, st); err != nil {
		errs = append(errs, err)
	}

	if err := h.deleteFirewall(ctx, client, st, serverID, req.KeyID); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return fmt.Errorf("cleaning up the box's remaining resources: %w", errors.Join(errs...))
	}

	return nil
}

// deleteServer deletes the box's server, looked up with find, waits until it
// is gone, and clears its recorded ID so a later Up creates a new one. A
// server that no longer exists is not an error.
func (h *hetznerProvider) deleteServer(
	ctx context.Context, client *hcloud.Client, st *state.Box,
	find func(context.Context, *hcloud.Client, *state.Box) (*hcloud.Server, error),
) error {
	server, err := find(ctx, client, st)

	switch {
	case errors.Is(err, errServerNotFound):
		h.log.Info("no server to delete", "name", st.Name)

	case err != nil:
		return fmt.Errorf("fetching server for deletion: %w", err)

	default:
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
	}

	delete(st.ProviderData, KeyServerID)

	return nil
}

// findUnrecorded records the box's server, SSH key and firewall when their
// IDs were never saved, as after a create cut short by a forced exit, which
// saves no state at all. Without it, Delete would leave them in place -- the
// VM running, the key and firewall blocking a later create under the box's
// name -- and a box whose server Up adopted would have no firewall to change.
//
// Each is taken only if it is shown to be the box's: the server and firewall,
// found by name, by labels carrying the box's key, as Up does; the SSH key by
// holding the box's public key, and by its labels if it has any.
func (h *hetznerProvider) findUnrecorded(ctx context.Context, client *hcloud.Client, req provider.Request) error {
	st, key := req.Box, req.KeyID

	st.EnsureProviderData()

	for _, r := range []struct {
		key string

		// find returns the ID of the box's resource, or 0 if it has none.
		find func() (int64, error)
	}{
		{KeyServerID, func() (int64, error) {
			server, owned, err := serverByName(ctx, client, st, key)
			if err != nil || !owned {
				return 0, err
			}

			return server.ID, nil
		}},
		{KeySSHKeyID, func() (int64, error) {
			sshKey, err := sshKeyByFingerprint(ctx, client, req.SSHPublicKey)
			if err != nil || sshKey == nil || !ownedByFingerprint(sshKey.Labels, st.Name, key) {
				return 0, err
			}

			return sshKey.ID, nil
		}},
		{KeyFirewallID, func() (int64, error) {
			name := boxname.HostPrefix + st.Name

			fw, _, err := client.Firewall.GetByName(ctx, name)
			if err != nil {
				return 0, fmt.Errorf("looking up firewall %s: %w", name, err)
			}

			if fw == nil || !provider.OwnedBy(fw.Labels, st.Name, key) {
				return 0, nil
			}

			return fw.ID, nil
		}},
	} {
		if st.ProviderData[r.key] != "" {
			continue
		}

		id, err := r.find()
		if err != nil {
			return err
		}

		if id != 0 {
			h.log.Warn("found the box's unrecorded resource", "name", st.Name, r.key, id)
			st.ProviderData[r.key] = strconv.FormatInt(id, 10)
		}
	}

	return nil
}

// deleteSSHKey removes the box's SSH key and clears its recorded ID.
func (h *hetznerProvider) deleteSSHKey(ctx context.Context, client *hcloud.Client, st *state.Box) error {
	id, err := recordedID(st, KeySSHKeyID)
	if err != nil || id == 0 {
		return err
	}

	sshKey, _, err := client.SSHKey.GetByID(ctx, id)
	if err != nil {
		return fmt.Errorf("fetching SSH key %d: %w", id, err)
	}

	if sshKey != nil {
		h.log.Info("deleting SSH key", "ssh_key_id", id)

		if _, err := client.SSHKey.Delete(ctx, sshKey); err != nil {
			return fmt.Errorf("deleting SSH key %d: %w", id, err)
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

	if _, err := provider.RequireKeyID(req); err != nil {
		return err
	}

	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	server, err := getServer(ctx, client, st)
	if err != nil {
		return fmt.Errorf("fetching server status: %w", err)
	}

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
