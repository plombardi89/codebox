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

func (c *cloud) Writes() int {
	c.api.mu.Lock()
	defer c.api.mu.Unlock()

	return c.api.writes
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

	ours := func(labels map[string]string) bool {
		return labels[labelBox] == name && labels[labelKey] == keyID
	}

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

func (c *cloud) FailFirewallAttach(t *testing.T) {
	t.Helper()

	c.api.failOn("POST /firewalls/{id}/actions/apply_to_resources", http.StatusConflict, "conflict")
}
