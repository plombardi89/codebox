package azure

import (
	"maps"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/providertest"
)

func TestConformance(t *testing.T) {
	t.Parallel()

	providertest.Run(t, harness{})
}

// harness runs the conformance suite against the fake Azure.
type harness struct{}

func (harness) New(t *testing.T) (provider.Provider, providertest.Cloud) {
	t.Helper()

	p, f := newTestProvider(t)

	return p, &cloud{f: f}
}

// cloud is the fake Azure, as the conformance suite sees it.
type cloud struct {
	f *fakeAzure
}

func (c *cloud) Config() provider.Config {
	return &Config{VMSize: DefaultVMSize, Location: DefaultLocation, SubscriptionID: testSubscription}
}

func (c *cloud) InvalidRebuilds() map[string]provider.Config {
	return map[string]provider.Config{
		"another region": &Config{
			VMSize: DefaultVMSize, Location: "eastus", LocationSet: true, SubscriptionID: testSubscription,
		},
		"another subscription": &Config{
			VMSize: DefaultVMSize, Location: DefaultLocation, SubscriptionID: "00000000-0000-0000-0000-0000000000ff",
		},
		"no VM size": &Config{
			VMSize: "", VMSizeSet: true, Location: DefaultLocation, SubscriptionID: testSubscription,
		},
		"a VM size Azure does not have": &Config{
			VMSize: "standard_d2ads_v9", VMSizeSet: true, Location: DefaultLocation, SubscriptionID: testSubscription,
		},
		"a VM size not offered in the box's region": &Config{
			VMSize: eastOnlyVMSize, VMSizeSet: true, Location: DefaultLocation, SubscriptionID: testSubscription,
		},
		"a VM size the subscription cannot use in the box's region": &Config{
			VMSize: restrictedVMSize, VMSizeSet: true, Location: DefaultLocation, SubscriptionID: testSubscription,
		},
		"a SKU that is not a VM size": &Config{
			VMSize: diskSKU, VMSizeSet: true, Location: DefaultLocation, SubscriptionID: testSubscription,
		},
		"an image the gallery does not have": &Config{
			VMSize: DefaultVMSize, Location: DefaultLocation, SubscriptionID: testSubscription,
			Image: "Fedora-Cloud-99-x64", ImageSet: true,
		},
		"a VM size that cannot boot the image": &Config{
			VMSize: armVMSize, VMSizeSet: true, Location: DefaultLocation, SubscriptionID: testSubscription,
		},
		"another provider's configuration": struct{}{},
	}
}

func (c *cloud) Writes() int { return c.f.writeCount() }

// labeledAs reports whether tags mark a resource as the box name's, by this
// codebox or an earlier one.
func labeledAs(tags map[string]*string, name string) bool {
	box, ok := provider.BoxOf(tagsOf(tags))

	return ok && box == name
}

// relabelLocked replaces the tags of every resource labeled as the box
// name's with what fn returns for them. c.f.mu must be held.
func (c *cloud) relabelLocked(name string, fn func(map[string]string) map[string]string) {
	relabel := func(tags *map[string]*string) {
		if labeledAs(*tags, name) {
			*tags = ptrTags(fn(tagsOf(*tags)))
		}
	}

	for _, rg := range c.f.rgs {
		relabel(&rg.Tags)
	}

	for _, v := range c.f.vms {
		relabel(&v.vm.Tags)
	}

	for _, vnet := range c.f.vnets {
		relabel(&vnet.Tags)
	}

	for _, pip := range c.f.pips {
		relabel(&pip.Tags)
	}

	for _, nic := range c.f.nics {
		relabel(&nic.Tags)
	}
}

// boxVMLocked returns the key of the VM labeled as the box name's, failing
// the test if there is none. c.f.mu must be held.
func (c *cloud) boxVMLocked(t *testing.T, name string) string {
	t.Helper()

	for k, v := range c.f.vms {
		if provider.OwnedBy(tagsOf(v.vm.Tags), name) {
			return k
		}
	}

	t.Fatalf("box %s has no VM", name)

	return ""
}

func (c *cloud) VM(t *testing.T, name string) providertest.VMState {
	t.Helper()

	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	for _, v := range c.f.vms {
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

func (c *cloud) HasResources(t *testing.T, name string) bool {
	t.Helper()

	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	found := false

	c.relabelLocked(name, func(tags map[string]string) map[string]string {
		found = true

		return tags
	})

	return found
}

// StopVM stops the box's VM as a shutdown from inside the guest does, which
// leaves it allocated.
func (c *cloud) StopVM(t *testing.T, name string) {
	t.Helper()

	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	c.f.vms[c.boxVMLocked(t, name)].powerState = "stopped"
}

func (c *cloud) DeleteVM(t *testing.T, name string) {
	t.Helper()

	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	k := c.boxVMLocked(t, name)

	delete(c.f.vms, k)
	delete(c.f.disks, k+"_osdisk_1")
}

func (c *cloud) GiveAway(t *testing.T, name string) {
	t.Helper()

	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	c.relabelLocked(name, func(tags map[string]string) map[string]string {
		out := maps.Clone(tags)
		out[provider.LabelBox] = "someone-else"

		return out
	})
}

func (c *cloud) MakeLegacy(t *testing.T, name string) {
	t.Helper()

	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	c.relabelLocked(name, func(map[string]string) map[string]string {
		return map[string]string{provider.LabelManaged: "true", provider.LabelBox: name, "codebox-key": "0123456789abcdef"}
	})
}

// Duplicate makes a second VM tagged as the box's in its resource group, as
// a rebuild of the box on two machines at once could.
func (c *cloud) Duplicate(t *testing.T, name string) {
	t.Helper()

	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	v := c.f.vms[c.boxVMLocked(t, name)]

	c.f.addVMLocked(resourceGroupOf(*v.vm.ID), "codebox-copy", "running", tagsOf(v.vm.Tags))
}

// Occupy reports that a box's create needs no name another resource could
// have: its resource group and VM are given fresh ones.
func (c *cloud) Occupy(t *testing.T, _ string) bool {
	t.Helper()

	return false
}
