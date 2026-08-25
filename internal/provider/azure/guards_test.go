package azure

import (
	"context"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// TestRequireProviderData replaces a class of unhelpful failures. Reading a
// missing key from ProviderData yields "", which the ARM SDK rejects with
// "parameter resourceGroupName cannot be empty" -- an SDK internals message
// that tells the user nothing about their box.
func TestRequireProviderData(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		box     *state.Box
		wantErr bool
	}{
		{
			name: "value present",
			box:  &state.Box{Name: "mybox", ProviderData: map[string]string{KeyResourceGroup: "codebox-mybox"}},
		},
		{
			name:    "key absent",
			box:     &state.Box{Name: "mybox", ProviderData: map[string]string{}},
			wantErr: true,
		},
		{
			name:    "value empty",
			box:     &state.Box{Name: "mybox", ProviderData: map[string]string{KeyResourceGroup: ""}},
			wantErr: true,
		},
		{
			name:    "provider data nil",
			box:     &state.Box{Name: "mybox"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := requireProviderData(tt.box, KeyResourceGroup, "resource group")

			if tt.wantErr {
				if err == nil {
					t.Fatal("requireProviderData() = nil error, want an error")
				}

				// The message must name the box and the missing thing.
				if !strings.Contains(err.Error(), "mybox") {
					t.Errorf("error %q does not name the box", err)
				}

				if !strings.Contains(err.Error(), "resource group") {
					t.Errorf("error %q does not name the missing resource", err)
				}

				return
			}

			if err != nil {
				t.Fatalf("requireProviderData() = %v, want nil", err)
			}

			if got != "codebox-mybox" {
				t.Errorf("got %q, want %q", got, "codebox-mybox")
			}
		})
	}
}

// TestRequireID guards the VM creation chain. Every ARM response field is a
// pointer, and a nil NSG ID in particular would have produced a NIC with no
// security group attached -- a VM with no SSH firewall rule at all.
func TestRequireID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		id      *string
		wantErr bool
	}{
		{name: "valid id", id: to.Ptr("/subscriptions/s/resourceGroups/rg/providers/x/y")},
		{name: "nil id", id: nil, wantErr: true},
		{name: "empty id", id: to.Ptr(""), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := requireID(tt.id, "network security group")

			if tt.wantErr {
				if err == nil {
					t.Fatal("requireID() = nil, want an error rather than a later nil-pointer panic")
				}

				if !strings.Contains(err.Error(), "network security group") {
					t.Errorf("error %q does not name the resource", err)
				}

				return
			}

			if err != nil {
				t.Errorf("requireID() = %v, want nil", err)
			}
		})
	}
}

// TestDown_MissingProviderDataIsActionable checks the guard end-to-end: the
// method must fail before reaching the SDK, so no cloud call is attempted with
// an empty resource group name.
func TestDown_MissingProviderDataIsActionable(t *testing.T) {
	// No t.Parallel: t.Setenv is incompatible with parallel tests.
	t.Setenv("AZURE_SUBSCRIPTION_ID", "00000000-0000-0000-0000-000000000000")

	p := &azureProvider{log: discardLogger()}

	err := p.Down(context.Background(), provider.Request{Box: &state.Box{Name: "mybox"}})
	if err == nil {
		t.Fatal("Down() with no provider data = nil, want an error")
	}

	if strings.Contains(err.Error(), "cannot be empty") {
		t.Errorf("error surfaced an SDK internals message rather than an actionable one: %v", err)
	}
}
