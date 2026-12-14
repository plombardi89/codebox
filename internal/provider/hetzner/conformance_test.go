package hetzner

import (
	"maps"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud/schema"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/providertest"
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

// relabelLocked calls fn with the labels of every resource labeled as the
// box name's, and replaces them with what it returns. c.api.mu must be held.
func (c *cloud) relabelLocked(name string, fn func(map[string]string) map[string]string) {
	ours := func(labels map[string]string) bool {
		return labels[provider.LabelManaged] == "true" && labels[provider.LabelBox] == name
	}

	for _, s := range c.api.servers {
		if ours(s.Labels) {
			s.Labels = fn(s.Labels)
		}
	}

	for _, k := range c.api.sshKeys {
		if ours(k.Labels) {
			k.Labels = fn(k.Labels)
		}
	}

	for _, fw := range c.api.firewalls {
		if ours(fw.Labels) {
			fw.Labels = fn(fw.Labels)
		}
	}
}

// boxServerLocked returns the server labeled as the box name's, failing the test
// if there is none. c.api.mu must be held.
func (c *cloud) boxServerLocked(t *testing.T, name string) *schema.Server {
	t.Helper()

	for _, s := range c.api.servers {
		if provider.OwnedBy(s.Labels, name) {
			return s
		}
	}

	t.Fatalf("box %s has no server", name)

	return nil
}

func (c *cloud) VM(t *testing.T, name string) providertest.VMState {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	for _, s := range c.api.servers {
		if !provider.OwnedBy(s.Labels, name) {
			continue
		}

		if s.Status == "off" {
			return providertest.VMStopped
		}

		return providertest.VMRunning
	}

	return providertest.VMAbsent
}

func (c *cloud) HasResources(t *testing.T, name string) bool {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	found := false

	c.relabelLocked(name, func(labels map[string]string) map[string]string {
		found = true

		return labels
	})

	return found
}

func (c *cloud) StopVM(t *testing.T, name string) {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	c.boxServerLocked(t, name).Status = "off"
}

func (c *cloud) DeleteVM(t *testing.T, name string) {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	id := c.boxServerLocked(t, name).ID

	for _, fw := range c.api.firewalls {
		c.api.detachLocked(fw, id)
	}

	delete(c.api.servers, id)
}

func (c *cloud) GiveAway(t *testing.T, name string) {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	c.relabelLocked(name, func(labels map[string]string) map[string]string {
		out := maps.Clone(labels)
		out[provider.LabelBox] = "someone-else"

		return out
	})
}

func (c *cloud) MakeLegacy(t *testing.T, name string) {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	c.relabelLocked(name, func(map[string]string) map[string]string {
		return map[string]string{provider.LabelManaged: "true", provider.LabelBox: name, "codebox-key": "0123456789abcdef"}
	})
}

func (c *cloud) Duplicate(t *testing.T, name string) {
	t.Helper()

	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	labels := c.boxServerLocked(t, name).Labels
	c.api.addServerLocked(name+"-copy", "running", maps.Clone(labels))
}

func (c *cloud) Occupy(t *testing.T, name string) bool {
	t.Helper()

	c.api.addServer(name, "running", map[string]string{"owner": "someone"})

	return true
}
