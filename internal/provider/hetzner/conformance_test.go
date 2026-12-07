package hetzner

import (
	"net/http"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/providertest"
	"github.com/plombardi89/codebox/internal/state"
)

func TestConformance(t *testing.T) {
	t.Parallel()

	providertest.Run(t, harness{})
}

// harness runs the conformance suite against the fake Hetzner API.
type harness struct{}

func (harness) New(t *testing.T) (provider.Provider, providertest.Cloud) {
	t.Helper()

	p, api := newTestProvider(t)

	return p, &cloud{api: api}
}

// cloud is the fake Hetzner API, as the conformance suite sees it.
type cloud struct {
	api *fakeAPI
}

func (c *cloud) Config() provider.Config {
	return &Config{ServerType: DefaultServerType, Location: DefaultLocation, Image: DefaultImage}
}

func (c *cloud) InvalidRebuilds() map[string]provider.Config {
	explicit := func(serverType, location, image string) *Config {
		return &Config{
			ServerType: serverType, ServerTypeSet: true,
			Location: location, LocationSet: true,
			Image: image,
		}
	}

	return map[string]provider.Config{
		"no server type":                      explicit("", DefaultLocation, DefaultImage),
		"a server type Hetzner does not have": explicit("cx999", DefaultLocation, DefaultImage),
		"no location":                         explicit(DefaultServerType, "", DefaultImage),
		"a location Hetzner does not have":    explicit(DefaultServerType, "atlantis", DefaultImage),
		"a server type the location lacks":    explicit("cax11", DefaultLocation, DefaultImage),
		"no image":                            explicit(DefaultServerType, DefaultLocation, ""),
		"an image Hetzner does not have":      explicit(DefaultServerType, DefaultLocation, "fedora-1"),
		"an image not for the server type's":  explicit("cax11", "fsn1", "fedora-x86-only"),
		"another provider's configuration":    struct{}{},
	}
}

func (c *cloud) Writes() int { return c.api.writeCount() }

func (c *cloud) OnWrite(t *testing.T, fn func()) {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	c.api.onWrite = fn
}

// recorded returns the ID the box records under key, failing the test if
// there is none.
func recorded(t *testing.T, box *state.Box, key string) int64 {
	t.Helper()

	id, err := recordedID(box, key)
	if err != nil || id == 0 {
		t.Fatalf("box records no %s (%v)", key, err)
	}

	return id
}

func (c *cloud) VM(t *testing.T, box *state.Box) providertest.VMState {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	for _, s := range c.api.servers {
		if s.Name != box.Name {
			continue
		}

		if s.Status == "off" {
			return providertest.VMStopped
		}

		return providertest.VMRunning
	}

	return providertest.VMAbsent
}

func (c *cloud) HasResources(t *testing.T, name, keyID string) bool {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	ours := func(labels map[string]string) bool { return provider.OwnedBy(labels, name, keyID) }

	for _, s := range c.api.servers {
		if ours(s.Labels) {
			return true
		}
	}

	for _, k := range c.api.sshKeys {
		if ours(k.Labels) {
			return true
		}
	}

	for _, fw := range c.api.firewalls {
		if ours(fw.Labels) {
			return true
		}
	}

	return false
}

func (c *cloud) StopVM(t *testing.T, box *state.Box) {
	t.Helper()

	c.api.setServerStatus(recorded(t, box, KeyServerID), "off")
}

func (c *cloud) DeleteVM(t *testing.T, box *state.Box) {
	t.Helper()

	id := recorded(t, box, KeyServerID)

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	for _, fw := range c.api.firewalls {
		c.api.detachLocked(fw, id)
	}

	delete(c.api.servers, id)
}

func (c *cloud) DetachFirewall(t *testing.T, box *state.Box) {
	t.Helper()

	c.api.detach(recorded(t, box, KeyFirewallID), recorded(t, box, KeyServerID))
}

func (c *cloud) ShareFirewall(t *testing.T, box *state.Box) {
	t.Helper()

	c.api.attach(recorded(t, box, KeyFirewallID), c.api.addServer("elsewhere", "running", nil))
}

func (c *cloud) DeleteFirewall(t *testing.T, box *state.Box) {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	delete(c.api.firewalls, recorded(t, box, KeyFirewallID))
}

func (c *cloud) FailFirewallWrites(t *testing.T) {
	t.Helper()

	c.api.failOn("POST /firewalls/{id}/actions/set_rules", http.StatusConflict, "conflict")
	c.api.failOn("POST /firewalls", http.StatusConflict, "conflict")
}

func (c *cloud) FailFirewallAttach(t *testing.T) {
	t.Helper()

	c.api.failOn("POST /firewalls/{id}/actions/apply_to_resources", http.StatusConflict, "conflict")
}

func (c *cloud) RestoreFirewallAttach(t *testing.T) {
	t.Helper()

	c.api.hook("POST /firewalls/{id}/actions/apply_to_resources", nil)
}

func (c *cloud) GiveToAnotherBox(t *testing.T, box *state.Box, keyID string) {
	t.Helper()

	var labels map[string]string
	if keyID != "" {
		labels = provider.OwnerLabels(box.Name, keyID)
	}

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	if s, ok := c.api.servers[recorded(t, box, KeyServerID)]; ok {
		s.Labels = labels
	}

	if k, ok := c.api.sshKeys[recorded(t, box, KeySSHKeyID)]; ok {
		k.Labels = labels
	}

	if fw, ok := c.api.firewalls[recorded(t, box, KeyFirewallID)]; ok {
		fw.Labels = labels
	}
}

func (c *cloud) DeleteEverything(t *testing.T, _ *state.Box) {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	clear(c.api.servers)
	clear(c.api.sshKeys)
	clear(c.api.firewalls)
}
