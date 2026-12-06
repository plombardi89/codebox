package azureutil_test

import (
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/azureutil"
)

// TestKeyVaultName pins the name derived for a resource group. It is how
// every existing box's vault is found again, so it must never change, and
// it must not depend on the casing of the group's ID.
func TestKeyVaultName(t *testing.T) {
	t.Parallel()

	const want = "cb-c0076e64e2ec52ce"

	rgID := azureutil.ResourceGroupID("00000000-0000-0000-0000-000000000000", "codebox-mybox")

	if got := azureutil.KeyVaultName(rgID); got != want {
		t.Errorf("KeyVaultName(%q) = %q, want %q", rgID, got, want)
	}

	if got := azureutil.KeyVaultName(strings.ToUpper(rgID)); got != want {
		t.Errorf("KeyVaultName(%q) = %q, want %q", strings.ToUpper(rgID), got, want)
	}

	if got := azureutil.KeyVaultURL(want); got != "https://"+want+".vault.azure.net" {
		t.Errorf("KeyVaultURL(%q) = %q", want, got)
	}
}

// TestSSHPrivateKeySecretName checks the constant against Azure's secret
// naming rules: 1-127 characters of alphanumerics and dashes only. A name that
// violates them would fail at runtime, when the key is already being stored.
func TestSSHPrivateKeySecretName(t *testing.T) {
	name := azureutil.SSHPrivateKeySecretName

	if name == "" {
		t.Fatal("SSHPrivateKeySecretName must not be empty")
	}

	if len(name) > 127 {
		t.Errorf("SSHPrivateKeySecretName length = %d, want <= 127", len(name))
	}

	for _, r := range name {
		isAlphanumeric := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlphanumeric && r != '-' {
			t.Errorf("SSHPrivateKeySecretName %q contains %q; Azure allows only alphanumerics and dashes", name, r)
		}
	}
}
