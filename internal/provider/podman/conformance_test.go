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

	providertest.Run(t, func(*testing.T) (provider.Provider, providertest.Cloud) {
		return newTestProvider()
	})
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

func (f *fakeEngine) Config() provider.Config { return &Config{} }

func (f *fakeEngine) InvalidRebuilds() map[string]provider.Config {
	return map[string]provider.Config{"another provider's configuration": struct{}{}}
}

func (f *fakeEngine) Writes() int { return f.writeCount() }

// ImmutableSurvivors implements providertest.ImmutableSurvivors: podman does
// not change the labels of an image or a network once it is made.
func (f *fakeEngine) ImmutableSurvivors() {}

func (f *fakeEngine) VisitLabels(visit func(map[string]string)) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, ctr := range f.ctrs {
		visit(ctr.labels)
	}

	for _, v := range f.vols {
		visit(v.labels)
	}

	for _, img := range f.imgs {
		visit(img.labels)
	}

	for _, n := range f.nets {
		visit(n.labels)
	}
}

// boxContainerLocked returns the container labeled as the box name's, or
// nil. f.mu must be held.
func (f *fakeEngine) boxContainerLocked(name string) *container {
	for _, ctr := range f.ctrs {
		if ownedAs(ctr.labels, name, kindContainer) {
			return ctr
		}
	}

	return nil
}

// mustBoxContainerLocked returns the box name's container, failing the test
// if it has none. f.mu must be held.
func (f *fakeEngine) mustBoxContainerLocked(t *testing.T, name string) *container {
	t.Helper()

	ctr := f.boxContainerLocked(name)
	if ctr == nil {
		t.Fatalf("box %s has no container", name)
	}

	return ctr
}

func (f *fakeEngine) VM(name string) providertest.VMState {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch ctr := f.boxContainerLocked(name); {
	case ctr == nil:
		return providertest.VMAbsent
	case ctr.running():
		return providertest.VMRunning
	default:
		return providertest.VMStopped
	}
}

func (f *fakeEngine) StopVM(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	f.mustBoxContainerLocked(t, name).status = "exited"
}

func (f *fakeEngine) DeleteVM(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	id := f.mustBoxContainerLocked(t, name).id
	delete(f.ctrs, id)
	delete(f.uses, id)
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

func (f *fakeEngine) Duplicate(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	ctr := f.mustBoxContainerLocked(t, name)

	if _, err := f.createContainerLocked(containerSpec{
		name: ctr.name + "-copy", image: ctr.image, labels: maps.Clone(ctr.labels),
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *fakeEngine) Occupy(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	id := "occupier"
	f.ctrs[id] = &container{
		id: id, name: resourceNames(name).container, status: "running", labels: map[string]string{"owner": "someone"},
	}

	return true
}
