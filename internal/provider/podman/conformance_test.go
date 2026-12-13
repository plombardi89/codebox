package podman

import (
	"log/slog"
	"maps"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/providertest"
)

func TestConformance(t *testing.T) {
	t.Parallel()

	providertest.Run(t, harness{})
}

// newTestProvider returns a provider that runs boxes on a fake podman, which
// it finds installed.
func newTestProvider() (*podmanProvider, *fakeEngine) {
	e := newFakeEngine()

	return &podmanProvider{
		log:      slog.New(slog.DiscardHandler),
		engine:   e,
		lookPath: func(file string) (string, error) { return "/usr/bin/" + file, nil },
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

// ImmutableSurvivors implements providertest.ImmutableSurvivors: podman does
// not change the labels of an image or a network once it is made.
func (c *cloud) ImmutableSurvivors() {}

var _ providertest.ImmutableSurvivors = (*cloud)(nil)

// labeledAs reports whether labels mark a resource as the box name's,
// by this codebox or an earlier one.
func labeledAs(labels map[string]string, name string) bool {
	return labels[provider.LabelManaged] == "true" && labels[provider.LabelBox] == name
}

// relabelLocked calls fn with the labels of every resource labeled as the
// box name's, and replaces them with what it returns. c.e.mu must be held.
func (c *cloud) relabelLocked(name string, fn func(map[string]string) map[string]string) {
	for _, ctr := range c.e.ctrs {
		if labeledAs(ctr.labels, name) {
			ctr.labels = fn(ctr.labels)
		}
	}

	for _, v := range c.e.vols {
		if labeledAs(v.labels, name) {
			v.labels = fn(v.labels)
		}
	}

	for _, img := range c.e.imgs {
		if labeledAs(img.labels, name) {
			img.labels = fn(img.labels)
		}
	}

	for _, n := range c.e.nets {
		if labeledAs(n.labels, name) {
			n.labels = fn(n.labels)
		}
	}
}

// boxContainerLocked returns the container labeled as the box name's, or
// nil. c.e.mu must be held.
func (c *cloud) boxContainerLocked(name string) *container {
	for _, ctr := range c.e.ctrs {
		if ownedAs(ctr.labels, name, kindContainer) {
			return ctr
		}
	}

	return nil
}

// mustBoxContainerLocked returns the box name's container, failing the test
// if it has none. c.e.mu must be held.
func (c *cloud) mustBoxContainerLocked(t *testing.T, name string) *container {
	t.Helper()

	ctr := c.boxContainerLocked(name)
	if ctr == nil {
		t.Fatalf("box %s has no container", name)
	}

	return ctr
}

func (c *cloud) VM(t *testing.T, name string) providertest.VMState {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	switch ctr := c.boxContainerLocked(name); {
	case ctr == nil:
		return providertest.VMAbsent
	case ctr.running():
		return providertest.VMRunning
	default:
		return providertest.VMStopped
	}
}

func (c *cloud) HasResources(t *testing.T, name string) bool {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	found := false

	c.relabelLocked(name, func(labels map[string]string) map[string]string {
		found = true

		return labels
	})

	return found
}

func (c *cloud) StopVM(t *testing.T, name string) {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	c.mustBoxContainerLocked(t, name).status = "exited"
}

func (c *cloud) DeleteVM(t *testing.T, name string) {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	id := c.mustBoxContainerLocked(t, name).id

	delete(c.e.ctrs, id)
	delete(c.e.uses, id)
}

func (c *cloud) GiveAway(t *testing.T, name string) {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	c.relabelLocked(name, func(labels map[string]string) map[string]string {
		out := maps.Clone(labels)
		out[provider.LabelBox] = "someone-else"

		return out
	})
}

func (c *cloud) MakeLegacy(t *testing.T, name string) {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	c.relabelLocked(name, legacyLabels)
}

// legacyLabels returns labels as an earlier codebox labeled a resource: with
// the ID of the box's key, and no schema.
func legacyLabels(labels map[string]string) map[string]string {
	out := map[string]string{
		provider.LabelManaged: "true", provider.LabelBox: labels[provider.LabelBox],
		"codebox-key": "0123456789abcdef",
	}

	if kind, ok := labels[labelKind]; ok {
		out[labelKind] = kind
	}

	return out
}

func (c *cloud) Duplicate(t *testing.T, name string) {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	ctr := c.mustBoxContainerLocked(t, name)

	if _, err := c.e.createContainerLocked(containerSpec{
		name: ctr.name + "-copy", image: ctr.image, labels: maps.Clone(ctr.labels),
	}); err != nil {
		t.Fatal(err)
	}
}

func (c *cloud) Occupy(t *testing.T, name string) bool {
	t.Helper()

	c.e.mu.Lock()
	defer c.e.mu.Unlock()

	id := "occupier"
	c.e.ctrs[id] = &container{
		id: id, name: resourceNames(name).container, status: "running", labels: map[string]string{"owner": "someone"},
	}

	return true
}
