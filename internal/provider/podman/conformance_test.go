package podman

import (
	"log/slog"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/providertest"
	"github.com/plombardi89/codebox/internal/state"
)

func TestConformance(t *testing.T) {
	t.Parallel()

	providertest.Run(t, harness{})
}

// testHost is the name of the machine the tests' boxes run on.
const testHost = "workstation"

// newTestProvider returns a provider on testHost, running boxes on a fake
// podman.
func newTestProvider() (*podmanProvider, *fakeEngine) {
	e := newFakeEngine()

	return &podmanProvider{
		log:      slog.New(slog.DiscardHandler),
		engine:   e,
		hostname: func() (string, error) { return testHost, nil },
		getenv:   func(string) string { return "" },
	}, e
}

// harness runs the conformance suite against a fake podman.
type harness struct{}

func (harness) New(t *testing.T) (provider.Provider, providertest.Cloud) {
	t.Helper()

	p, e := newTestProvider()

	return p, &cloud{e: e}
}

// cloud is the fake podman, as the conformance suite sees it.
type cloud struct {
	e *fakeEngine
}

func (c *cloud) Config() provider.Config { return &Config{} }

func (c *cloud) InvalidRebuilds() map[string]provider.Config {
	return map[string]provider.Config{"another provider's configuration": struct{}{}}
}

func (c *cloud) Writes() int { return c.e.writeCount() }

func (c *cloud) OnWrite(t *testing.T, fn func()) {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	c.e.onWrite = fn
}

// boxContainer returns the box's container, by the ID its state records or
// else by its name, or nil.
func (c *cloud) boxContainer(box *state.Box) *container {
	if id := box.ProviderData[KeyContainerID]; id != "" {
		return c.e.containers[id]
	}

	return c.e.containerLocked(resourceNames(box.Name, "").container)
}

func (c *cloud) VM(t *testing.T, box *state.Box) providertest.VMState {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	switch ctr := c.boxContainer(box); {
	case ctr == nil:
		return providertest.VMAbsent
	case ctr.running():
		return providertest.VMRunning
	default:
		return providertest.VMStopped
	}
}

func (c *cloud) HasResources(t *testing.T, name, keyID string) bool {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	ours := func(labels map[string]string) bool { return provider.OwnedBy(labels, name, keyID) }

	for _, ctr := range c.e.containers {
		if ours(ctr.labels) {
			return true
		}
	}

	for _, v := range c.e.volumes {
		if ours(v.labels) {
			return true
		}
	}

	for _, img := range c.e.images {
		if ours(img.labels) {
			return true
		}
	}

	for _, n := range c.e.nets {
		if ours(n.labels) {
			return true
		}
	}

	return false
}

// recordedContainer returns the container the box's state records.
func (c *cloud) recordedContainer(t *testing.T, box *state.Box) *container {
	t.Helper()

	ctr := c.e.containers[box.ProviderData[KeyContainerID]]
	if ctr == nil {
		t.Fatalf("box records no container that exists (%q)", box.ProviderData[KeyContainerID])
	}

	return ctr
}

func (c *cloud) StopVM(t *testing.T, box *state.Box) {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	c.recordedContainer(t, box).status = "exited"
}

func (c *cloud) DeleteVM(t *testing.T, box *state.Box) {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	id := c.recordedContainer(t, box).id

	delete(c.e.containers, id)
	delete(c.e.uses, id)
}

func (c *cloud) GiveToAnotherBox(t *testing.T, box *state.Box, keyID string) {
	t.Helper()

	var labels map[string]string
	if keyID != "" {
		labels = provider.OwnerLabels(box.Name, keyID)
	}

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	if ctr, ok := c.e.containers[box.ProviderData[KeyContainerID]]; ok {
		ctr.labels = labels
	}

	for _, k := range []string{KeyHomeVolume, KeyTailscaleVolume} {
		if v, ok := c.e.volumes[box.ProviderData[k]]; ok {
			v.labels = labels
		}
	}

	if img := c.e.imageLocked(box.ProviderData[KeyImage]); img != nil {
		img.labels = labels
	}

	if n, ok := c.e.nets[box.ProviderData[KeyNetwork]]; ok {
		n.labels = labels
	}
}

func (c *cloud) DeleteEverything(t *testing.T, _ *state.Box) {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	clear(c.e.containers)
	clear(c.e.uses)
	clear(c.e.volumes)
	clear(c.e.images)
	clear(c.e.nets)
}
