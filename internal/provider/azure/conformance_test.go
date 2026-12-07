package azure

import (
	"net/http"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/providertest"
	"github.com/plombardi89/codebox/internal/state"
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
		"another provider's configuration": struct{}{},
	}
}

func (c *cloud) Writes() int { return c.f.writeCount() }

func (c *cloud) OnWrite(t *testing.T, fn func()) {
	t.Helper()

	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	c.f.onWrite = fn
}

// group returns the resource group a box's resources are in.
func group(box *state.Box) string {
	return rgPrefix + box.Name
}

func (c *cloud) VM(t *testing.T, box *state.Box) providertest.VMState {
	t.Helper()

	switch power, ok := c.f.vm(group(box)); {
	case !ok:
		return providertest.VMAbsent
	case power == "running":
		return providertest.VMRunning
	default:
		return providertest.VMStopped
	}
}

func (c *cloud) HasResources(t *testing.T, name, keyID string) bool {
	t.Helper()

	return c.f.hasResourceGroup(rgPrefix+name) && provider.OwnedBy(c.f.resourceGroupTags(rgPrefix+name), name, keyID)
}

// StopVM stops the box's VM as a shutdown from inside the guest does, which
// leaves it allocated.
func (c *cloud) StopVM(t *testing.T, box *state.Box) {
	t.Helper()

	c.f.setPowerState(group(box), "stopped")
}

func (c *cloud) DeleteVM(t *testing.T, box *state.Box) {
	t.Helper()

	c.f.deleteVM(group(box))
}

func (c *cloud) DetachFirewall(t *testing.T, box *state.Box) {
	t.Helper()

	c.f.detachNSG(group(box))
}

func (c *cloud) ShareFirewall(t *testing.T, box *state.Box) {
	t.Helper()

	c.f.attachNSGTo(group(box), armID("elsewhere", "Microsoft.Network/networkInterfaces", "other"), "")
}

func (c *cloud) DeleteFirewall(t *testing.T, box *state.Box) {
	t.Helper()

	c.f.deleteNSG(group(box))
}

func (c *cloud) FailFirewallWrites(t *testing.T) {
	t.Helper()

	c.f.failOn("SecurityGroupsClient.BeginCreateOrUpdate", http.StatusConflict)
}

func (c *cloud) FailFirewallAttach(t *testing.T) {
	t.Helper()

	c.f.failOn("InterfacesClient.BeginCreateOrUpdate", http.StatusConflict)
}

func (c *cloud) RestoreFirewallAttach(t *testing.T) {
	t.Helper()

	c.f.stopFailing("InterfacesClient.BeginCreateOrUpdate")
}

func (c *cloud) GiveToAnotherBox(t *testing.T, box *state.Box, keyID string) {
	t.Helper()

	tags := map[string]*string{tagUserID: to.Ptr(testObjectID)}

	if keyID != "" {
		for k, v := range provider.OwnerLabels(box.Name, keyID) {
			tags[k] = to.Ptr(v)
		}
	}

	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	if rg, ok := c.f.rgs[key(group(box))]; ok {
		rg.Tags = tags
	}
}

func (c *cloud) DeleteEverything(t *testing.T, box *state.Box) {
	t.Helper()

	c.f.deleteResourceGroup(group(box))
}
