package azure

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

func (c *cloud) Writes() int {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()

	return c.f.writes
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

func (c *cloud) FailFirewallAttach(t *testing.T) {
	t.Helper()

	c.f.failOn("InterfacesClient.BeginCreateOrUpdate", http.StatusConflict)
}
