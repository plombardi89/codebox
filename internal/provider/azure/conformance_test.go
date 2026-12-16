package azure

import (
	"maps"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/providertest"
)

func TestConformance(t *testing.T) {
	t.Parallel()

	providertest.Run(t, func(t *testing.T) (provider.Provider, providertest.Cloud) {
		return newTestProvider(t)
	})
}

func (f *fakeAzure) Config() provider.Config { return defaultConfig() }

func (f *fakeAzure) InvalidRebuilds() map[string]provider.Config {
	size := func(name string) *Config {
		cfg := defaultConfig()
		cfg.VMSize, cfg.VMSizeSet = name, true

		return cfg
	}

	return map[string]provider.Config{
		"another region": &Config{
			VMSize: DefaultVMSize, Location: "eastus", LocationSet: true, SubscriptionID: testSubscription,
		},
		"another subscription": &Config{
			VMSize: DefaultVMSize, Location: DefaultLocation, SubscriptionID: "00000000-0000-0000-0000-0000000000ff",
		},
		"no VM size":                                                size(""),
		"a VM size Azure does not have":                             size("standard_d2ads_v9"),
		"a VM size not offered in the box's region":                 size(eastOnlyVMSize),
		"a VM size the subscription cannot use in the box's region": size(restrictedVMSize),
		"a SKU that is not a VM size":                               size(diskSKU),
		"an image the gallery does not have": &Config{
			VMSize: DefaultVMSize, Location: DefaultLocation, SubscriptionID: testSubscription,
			Image: "Fedora-Cloud-99-x64", ImageSet: true,
		},
		"a VM size that cannot boot the image": size(armVMSize),
		"another provider's configuration":     struct{}{},
	}
}

func (f *fakeAzure) Writes() int { return f.writeCount() }

func (f *fakeAzure) VisitLabels(visit func(map[string]string)) {
	f.mu.Lock()
	defer f.mu.Unlock()

	update := func(tags *map[string]*string) {
		before := tagsOf(*tags)
		labels := maps.Clone(before)
		visit(labels)

		if !maps.Equal(labels, before) {
			*tags = ptrTags(labels)
		}
	}

	for _, rg := range f.rgs {
		update(&rg.Tags)
	}

	for _, v := range f.vms {
		update(&v.vm.Tags)
	}

	for _, vnet := range f.vnets {
		update(&vnet.Tags)
	}

	for _, pip := range f.pips {
		update(&pip.Tags)
	}

	for _, nic := range f.nics {
		update(&nic.Tags)
	}
}

// boxVMLocked returns the key of the VM labeled as the box name's, failing
// the test if there is none. f.mu must be held.
func (f *fakeAzure) boxVMLocked(t *testing.T, name string) string {
	t.Helper()

	for k, v := range f.vms {
		if provider.OwnedBy(tagsOf(v.vm.Tags), name) {
			return k
		}
	}

	t.Fatalf("box %s has no VM", name)

	return ""
}

func (f *fakeAzure) VM(name string) providertest.VMState {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, v := range f.vms {
		if !provider.OwnedBy(tagsOf(v.vm.Tags), name) {
			continue
		}

		if v.powerState == "running" {
			return providertest.VMRunning
		}

		return providertest.VMStopped
	}

	return providertest.VMAbsent
}

// StopVM stops the box's VM as a shutdown from inside the guest does, which
// leaves it allocated.
func (f *fakeAzure) StopVM(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	f.vms[f.boxVMLocked(t, name)].powerState = "stopped"
}

func (f *fakeAzure) DeleteVM(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	k := f.boxVMLocked(t, name)
	delete(f.vms, k)
	delete(f.disks, k+"_osdisk_1")
}

// Duplicate makes a second VM tagged as the box's in its resource group, as
// a rebuild of the box on two machines at once could.
func (f *fakeAzure) Duplicate(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	v := f.vms[f.boxVMLocked(t, name)]
	f.addVMLocked(resourceGroupOf(*v.vm.ID), "codebox-copy", "running", tagsOf(v.vm.Tags))
}

// Occupy reports that a box's create needs no name another resource could
// have: its resource group and VM are given fresh ones.
func (f *fakeAzure) Occupy(string) bool { return false }
