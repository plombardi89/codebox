package azure

import (
	"testing"
)

// TestRequireID guards the VM creation chain. Every ARM response field is a
// pointer, and a public IP or NIC reported as created with no ID must stop
// the create, rather than panic deep in a later call.
func TestRequireID(t *testing.T) {
	t.Parallel()

	if _, err := requireID(nil, "network interface"); err == nil {
		t.Fatal("requireID(nil) = nil error, want an error rather than a later nil-pointer panic")
	}
}
