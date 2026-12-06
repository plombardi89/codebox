package azure

import (
	"context"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// TestRequireID guards the VM creation chain. Every ARM response field is a
// pointer, and a nil NSG ID in particular would produce a NIC with no
// security group attached -- a VM with no SSH firewall rule at all.
func TestRequireID(t *testing.T) {
	t.Parallel()

	if _, err := requireID(nil, "network security group"); err == nil {
		t.Fatal("requireID(nil) = nil error, want an error rather than a later nil-pointer panic")
	}
}

// TestDown_MissingProviderDataIsActionable checks the guard end-to-end: the
// method must fail before reaching the SDK, so no cloud call is attempted with
// an empty resource group name.
func TestDown_MissingProviderDataIsActionable(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)

	err := p.Down(context.Background(), provider.Request{
		Box:    &state.Box{Name: "mybox"},
		Config: &Config{SubscriptionID: testSubscription},
		KeyID:  testKeyID,
	})
	if err == nil || !strings.Contains(err.Error(), "no resource group recorded") {
		t.Fatalf("Down() with no provider data = %v, want an error naming what is missing", err)
	}

	if f.called("VirtualMachinesClient.BeginDeallocate") {
		t.Error("Down called Azure with no resource group")
	}
}
