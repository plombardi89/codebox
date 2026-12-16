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

	providertest.Run(t, func(t *testing.T) (provider.Provider, providertest.Cloud) {
		return newTestProvider(t)
	})
}

func (f *fakeAPI) Config() provider.Config { return defaultConfig() }

func (f *fakeAPI) InvalidRebuilds() map[string]provider.Config {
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

func (f *fakeAPI) Writes() int { return f.writeCount() }

func (f *fakeAPI) VisitLabels(visit func(map[string]string)) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, s := range f.servers {
		visit(s.Labels)
	}

	for _, k := range f.sshKeys {
		visit(k.Labels)
	}

	for _, fw := range f.firewalls {
		visit(fw.Labels)
	}
}

func (f *fakeAPI) boxServerLocked(name string) *schema.Server {
	for _, s := range f.servers {
		if provider.OwnedBy(s.Labels, name) {
			return s
		}
	}

	return nil
}

func (f *fakeAPI) VM(name string) providertest.VMState {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch s := f.boxServerLocked(name); {
	case s == nil:
		return providertest.VMAbsent
	case s.Status == "off":
		return providertest.VMStopped
	default:
		return providertest.VMRunning
	}
}

func (f *fakeAPI) mustServerLocked(t *testing.T, name string) *schema.Server {
	t.Helper()

	s := f.boxServerLocked(name)
	if s == nil {
		t.Fatalf("box %s has no server", name)
	}

	return s
}

func (f *fakeAPI) StopVM(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	f.mustServerLocked(t, name).Status = "off"
}

func (f *fakeAPI) DeleteVM(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	id := f.mustServerLocked(t, name).ID

	for _, fw := range f.firewalls {
		f.detachLocked(fw, id)
	}

	delete(f.servers, id)
}

func (f *fakeAPI) Duplicate(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	labels := f.mustServerLocked(t, name).Labels
	f.addServerLocked(name+"-copy", "running", maps.Clone(labels))
}

func (f *fakeAPI) Occupy(name string) bool {
	f.addServer(name, "running", map[string]string{"owner": "someone"})

	return true
}
