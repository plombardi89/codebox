package azure

import (
	"testing"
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
