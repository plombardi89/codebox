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
func getServer(ctx context.Context, client *hcloud.Client, st *state.Box) (*hcloud.Server, error) {
	raw, ok := st.ProviderData[KeyServerID]
	if !ok {
		return nil, fmt.Errorf("server_id not found in provider data")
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
	case hcloud.ServerStatusRunning:
		h.log.Debug("server already running", "name", st.Name)
		st.SetUp(publicIPv4(server))
		h.log.Debug("server IP", "ip", st.IP)

		return nil

	case hcloud.ServerStatusOff:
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

	case hcloud.ServerStatusInitializing, hcloud.ServerStatusStarting,
		hcloud.ServerStatusStopping, hcloud.ServerStatusMigrating,
		hcloud.ServerStatusRebuilding:
		// Transient states settle on their own. Waiting is far friendlier
		// than failing a command the user will simply retry.
		h.log.Info("waiting for server to settle", "name", st.Name, "status", server.Status)

		settled, err := h.waitForStableStatus(ctx, client, st)
		if err != nil {
			return err
		}

		if settled.Status != hcloud.ServerStatusRunning {
			return fmt.Errorf("server settled in status %s, expected running", settled.Status)
		}

		st.SetUp(publicIPv4(settled))

		return nil

	default:
		return fmt.Errorf("server is in unexpected status: %s", server.Status)
	}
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

	serverType, location, image := cfg.ServerType, cfg.Location, cfg.Image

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

	// No existing server -- create from scratch.
	st.EnsureProviderData()

	// Create or reuse SSH key in Hetzner.
	sshKeyName := boxname.HostPrefix + st.Name

	sshKey, _, err := client.SSHKey.GetByName(ctx, sshKeyName)
	if err != nil {
		return fmt.Errorf("looking up SSH key: %w", err)
	}

	if sshKey == nil {
		h.log.Info("creating SSH key", "name", sshKeyName)

		sshKey, _, err = client.SSHKey.Create(ctx, hcloud.SSHKeyCreateOpts{
			Name:      sshKeyName,
			PublicKey: req.SSHPublicKey,
		})
		if err != nil {
			return fmt.Errorf("creating SSH key: %w", err)
		}
	} else {
		h.log.Debug("SSH key already exists", "name", sshKeyName)
	}

	st.ProviderData[KeySSHKeyID] = fmt.Sprintf("%d", sshKey.ID)

	// Create server.
	h.log.Info("creating server", "name", st.Name, "type", serverType, "location", location, "image", image)

	// Create the firewall before the server and attach it at creation time,
	// so there is no window in which the box is reachable without one.
	// req.AllowedSSHCIDRs is empty by default, which produces a firewall with
	// no inbound rules: Hetzner then denies all inbound traffic and the box is
	// reached over Tailscale.
	fw, err := h.ensureFirewall(ctx, client, st, req.AllowedSSHCIDRs)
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
	})
	if err != nil {
		return fmt.Errorf("creating server: %w", err)
	}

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

	if result.Server == nil {
		return fmt.Errorf("server creation reported success but returned no server")
	}

	st.ProviderData[KeyServerID] = fmt.Sprintf("%d", result.Server.ID)
	st.SetUp(publicIPv4(result.Server))
	st.Image = image

	if st.IP == "" {
		h.log.Warn("server created without a public IPv4 address", "server_id", result.Server.ID)
	}

	h.log.Debug("server created", "server_id", result.Server.ID, "ip", st.IP)

	return nil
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

	server, err := getServer(ctx, client, st)
	if err != nil {
		if errors.Is(err, errServerNotFound) {
			h.log.Info("server already gone, skipping deletion", "name", st.Name)
		} else {
			return fmt.Errorf("fetching server for deletion: %w", err)
		}
	} else {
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

	// Clean up the SSH key.
	if raw, ok := st.ProviderData[KeySSHKeyID]; ok {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			h.log.Warn("could not parse SSH key ID for cleanup", "ssh_key_id", raw, "error", err)
		} else {
			sshKey, _, err := client.SSHKey.GetByID(ctx, id)
			if err != nil {
				h.log.Warn("could not fetch SSH key for cleanup", "ssh_key_id", id, "error", err)
			} else if sshKey != nil {
				if _, err := client.SSHKey.Delete(ctx, sshKey); err != nil {
					h.log.Warn("could not delete SSH key", "ssh_key_id", id, "error", err)
				}
			}
		}
	}

	// Remove the firewall once the server is gone; an orphan would otherwise
	// count against the project quota forever.
	if err := h.deleteFirewall(ctx, client, st); err != nil {
		h.log.Warn("could not delete firewall", "name", st.Name, "error", err)
	}

	// Drop the identifiers of resources that no longer exist. Leaving them
	// behind made a later Up fetch a deleted server and fail permanently,
	// with no way to recover short of deleting the local box directory.
	delete(st.ProviderData, KeyServerID)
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
