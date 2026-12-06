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
	return &hetznerProvider{log: log}
}

// hetznerProvider implements provider.Provider using the Hetzner Cloud API.
type hetznerProvider struct {
	log *slog.Logger

	// newClient builds the API client. It is a field so tests can point the
	// provider at a fake API; production wiring leaves it nil and the client
	// is built from HCLOUD_TOKEN.
	newClient func() (*hcloud.Client, error)

	// timing overrides polling intervals and deadlines. The zero value
	// selects the production defaults.
	timing timing
}

// timing holds the intervals and deadlines the provider polls with.
type timing struct {
	statusPoll     time.Duration
	statusDeadline time.Duration
	gonePoll       time.Duration
	goneMaxPoll    time.Duration
	goneDeadline   time.Duration
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}

	return def
}

// getServer fetches the server identified by the "server_id" entry in
// st.ProviderData.
//
// A box with no recorded server is reported as errServerNotFound, the same as
// one whose server has been deleted: in both cases there is no server to act
// on, and cleanup of the box's other resources must still proceed.
func getServer(ctx context.Context, client *hcloud.Client, st *state.Box) (*hcloud.Server, error) {
	raw := st.ProviderData[KeyServerID]
	if raw == "" {
		return nil, fmt.Errorf("box %q has no server recorded: %w", st.Name, errServerNotFound)
	}

	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parsing server_id %q: %w", raw, err)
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

// publicIPv4 returns a server's public IPv4 address, or the empty string when
// it has none.
//
// net.IP is a slice, so calling String() on an absent address yields the
// literal text "<nil>". That string was previously persisted to state.json,
// written into the generated SSH config, and handed to the readiness probe.
func publicIPv4(server *hcloud.Server) string {
	if server == nil || server.PublicNet.IPv4.IP == nil {
		return ""
	}

	return server.PublicNet.IPv4.IP.String()
}

// resumeServer brings an existing server to a running state.
//
// It returns errServerNotFound if the server has disappeared, so the caller
// can fall through and recreate it.
func (h *hetznerProvider) resumeServer(ctx context.Context, client *hcloud.Client, st *state.Box) error {
	server, err := getServer(ctx, client, st)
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
	pollInterval := orDefault(h.timing.statusPoll, 3*time.Second)
	maxWait := orDefault(h.timing.statusDeadline, 5*time.Minute)

	deadline := time.Now().Add(maxWait)

	for {
		server, err := getServer(ctx, client, st)
		if err != nil {
			return nil, err
		}

		switch server.Status {
		case hcloud.ServerStatusRunning, hcloud.ServerStatusOff:
			return server, nil
		}

		if time.Now().After(deadline) {
			return nil, fmt.Errorf("server stuck in status %s after %s", server.Status, maxWait)
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// settingsFor resolves what to create a box's server with.
//
// A server rebuilt -- by --recreate, or after it was deleted out of band --
// keeps the type and location it was created with unless others are given
// explicitly. Without them recorded, a box created with --hetzner-location
// fsn1 was silently rebuilt in the default location, on the default type.
// The image follows the flags, so a rebuild picks up a newer default.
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

	cfg, err := configFrom(req)
	if err != nil {
		return err
	}

	client, err := h.client()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	serverType, location, image := settingsFor(cfg, st)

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

	st.EnsureProviderData()

	key, err := keyLabel(req.SSHPublicKey)
	if err != nil {
		return err
	}

	// A server with this name may already exist if an earlier create was
	// interrupted after the server was made but before its ID was saved.
	adopted, err := h.adoptServer(ctx, client, st, key)
	if err != nil {
		return err
	}

	if adopted {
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
		Labels:    boxLabels(st.Name, key),
	})
	if err != nil {
		return fmt.Errorf("creating server: %w", err)
	}

	if result.Server == nil {
		return fmt.Errorf("server creation reported success but returned no server")
	}

	// Record the server the moment it exists, before waiting on anything.
	// The waits below take tens of seconds; an interrupt or a failed action
	// during them would otherwise leave a running, billed server that no
	// local record names, and whose name blocks creating a replacement.
	st.ProviderData[KeyServerID] = strconv.FormatInt(result.Server.ID, 10)
	st.ProviderData[KeyServerType] = serverType
	st.ProviderData[KeyLocation] = location

	// Wait for the create action to complete.
	if err := client.Action.WaitFor(ctx, result.Action); err != nil {
		return fmt.Errorf("waiting for server creation: %w", err)
	}

	// Wait for additional actions (e.g. network setup) that are part of
	// server creation.
	for _, a := range result.NextActions {
		if err := client.Action.WaitFor(ctx, a); err != nil {
			return fmt.Errorf("waiting for server next action: %w", err)
		}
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
	server, _, err := client.Server.GetByName(ctx, st.Name)
	if err != nil {
		return false, fmt.Errorf("checking for an existing server named %q: %w", st.Name, err)
	}

	if server == nil {
		return false, nil
	}

	if !ownedByName(server.Labels, st.Name, key) {
		return false, fmt.Errorf(
			"a server named %q already exists in this Hetzner project but was not created for this box; "+
				"it may belong to another machine's box of the same name. Choose a different box name", st.Name)
	}

	h.log.Warn("adopting an existing server created for this box", "name", st.Name, "server_id", server.ID)
	st.ProviderData[KeyServerID] = strconv.FormatInt(server.ID, 10)

	return true, nil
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
	fingerprint, err := md5Fingerprint(publicKey)
	if err != nil {
		return nil, err
	}

	sshKey, _, err := client.SSHKey.GetByFingerprint(ctx, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("looking up SSH key: %w", err)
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
		Labels:    boxLabels(st.Name, key),
	})
	if err != nil {
		return nil, fmt.Errorf("creating SSH key: %w", err)
	}

	return sshKey, nil
}

func (h *hetznerProvider) Down(ctx context.Context, req provider.Request) error {
	st := req.Box

	client, err := h.client()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	server, err := getServer(ctx, client, st)
	if err != nil {
		if errors.Is(err, errServerNotFound) {
			h.log.Info("server already gone, skipping power off", "name", st.Name)
			st.SetDown()

			return nil
		}

		return fmt.Errorf("fetching server for power off: %w", err)
	}

	h.log.Info("powering off server", "name", st.Name)

	action, _, err := client.Server.Poweroff(ctx, server)
	if err != nil {
		return fmt.Errorf("powering off server: %w", err)
	}

	if err := client.Action.WaitFor(ctx, action); err != nil {
		return fmt.Errorf("waiting for power off: %w", err)
	}

	st.SetDown()

	return nil
}

func (h *hetznerProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	st := req.Box

	client, err := h.client()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	server, err := getServer(ctx, client, st)
	if err != nil {
		if errors.Is(err, errServerNotFound) {
			h.log.Info("server already gone, skipping deletion", "name", st.Name)
			delete(st.ProviderData, KeyServerID)

			return nil
		}

		return fmt.Errorf("fetching server for deletion: %w", err)
	}

	h.log.Info("deleting server", "name", st.Name)

	result, _, err := client.Server.DeleteWithResult(ctx, server)
	if err != nil {
		return fmt.Errorf("deleting server: %w", err)
	}

	if result.Action != nil {
		if err := client.Action.WaitFor(ctx, result.Action); err != nil {
			return fmt.Errorf("waiting for server deletion: %w", err)
		}
	}

	// The delete action completing does not mean the name is free yet. Up
	// runs straight after this on --recreate and creates a server with the
	// same name, which fails while the old one is still listed.
	if err := h.waitForServerGone(ctx, client, server.ID); err != nil {
		return err
	}

	// Clear server ID so Up() creates a new one.
	delete(st.ProviderData, KeyServerID)

	return nil
}

func (h *hetznerProvider) Delete(ctx context.Context, req provider.Request) error {
	st := req.Box

	client, err := h.client()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	if err := h.findUnrecordedServer(ctx, client, req); err != nil {
		return err
	}

	serverID := recordedServerID(st)
	server, err := getServer(ctx, client, st)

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

		// Wait for the delete action to complete.
		if result.Action != nil {
			h.log.Info("waiting for server deletion", "name", st.Name)

			if err := client.Action.WaitFor(ctx, result.Action); err != nil {
				return fmt.Errorf("waiting for server deletion: %w", err)
			}
		}

		if err := h.waitForServerGone(ctx, client, server.ID); err != nil {
			return err
		}
	}

	// The server is gone, so its identifier is now meaningless. Leaving it
	// behind made a later Up fetch a deleted server.
	delete(st.ProviderData, KeyServerID)

	// The SSH key and firewall outlive the server. A failure to remove either
	// is returned rather than logged, so the caller keeps local state -- the
	// only record of what is left to clean up -- and a retry can finish.
	var errs []error

	if err := h.deleteSSHKey(ctx, client, st); err != nil {
		errs = append(errs, err)
	}

	if err := h.deleteFirewall(ctx, client, st, serverID); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return fmt.Errorf("cleaning up the box's remaining resources: %w", errors.Join(errs...))
	}

	return nil
}

// findUnrecordedServer records the box's server when its ID was never saved,
// as after a create whose response was lost.
//
// Delete then found no server: it left the box's VM running, and refused to
// delete its firewall as "attached to a server that does not belong to the
// box". The server is looked up by name and taken only if its labels carry
// the box's key, as Up does; a same-named server that is not the box's is
// left alone.
func (h *hetznerProvider) findUnrecordedServer(ctx context.Context, client *hcloud.Client, req provider.Request) error {
	st := req.Box
	if st.ProviderData[KeyServerID] != "" {
		return nil
	}

	// Without a readable key no server can be shown to be the box's, so
	// none is taken -- and that is no reason to stop the rest of the delete.
	key, err := keyLabel(req.SSHPublicKey)
	if err != nil {
		return nil
	}

	server, _, err := client.Server.GetByName(ctx, st.Name)
	if err != nil {
		return fmt.Errorf("checking for an unrecorded server named %q: %w", st.Name, err)
	}

	if server == nil || !ownedByName(server.Labels, st.Name, key) {
		return nil
	}

	h.log.Warn("found the box's unrecorded server", "name", st.Name, "server_id", server.ID)
	st.EnsureProviderData()
	st.ProviderData[KeyServerID] = strconv.FormatInt(server.ID, 10)

	return nil
}

// deleteSSHKey removes the box's SSH key and clears its recorded ID.
func (h *hetznerProvider) deleteSSHKey(ctx context.Context, client *hcloud.Client, st *state.Box) error {
	raw := st.ProviderData[KeySSHKeyID]
	if raw == "" {
		return nil
	}

	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("parsing ssh_key_id %q: %w", raw, err)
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

// waitForServerGone polls until a deleted server disappears from the API.
//
// The previous implementation looped forever with no deadline and treated any
// API error as success, so an expired token or a rate limit was silently
// reported as "deleted".
func (h *hetznerProvider) waitForServerGone(ctx context.Context, client *hcloud.Client, serverID int64) error {
	interval := orDefault(h.timing.gonePoll, 500*time.Millisecond)
	maxInterval := orDefault(h.timing.goneMaxPoll, 8*time.Second)
	maxWait := orDefault(h.timing.goneDeadline, 2*time.Minute)

	deadline := time.Now().Add(maxWait)

	for {
		s, _, err := client.Server.GetByID(ctx, serverID)
		if err != nil {
			// A 404 is the expected terminal state; anything else is a real
			// failure and must not be mistaken for successful deletion.
			if hcloud.IsError(err, hcloud.ErrorCodeNotFound) {
				return nil
			}

			return fmt.Errorf("waiting for server %d to be deleted: %w", serverID, err)
		}

		if s == nil {
			return nil
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("server %d still present %s after deletion was requested", serverID, maxWait)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}

		// Back off to avoid hammering the API and tripping rate limits.
		if interval < maxInterval {
			interval *= 2
		}
	}
}

func (h *hetznerProvider) Status(ctx context.Context, req provider.Request) error {
	st := req.Box

	client, err := h.client()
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
