package azure

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// keyVaultPrefix is prepended to every generated Key Vault name.
const keyVaultPrefix = "cb-"

// keyVaultName returns a deterministic Key Vault name derived from the full
// ARM resource group ID. The ID is normalised to lowercase before hashing so
// the result is stable across case variations.
//
// Format: "cb-" + first 16 hex chars of SHA-256 = 19 characters, within the
// 3-24 character Azure Key Vault name limit.
//
// Key Vault names are globally unique across all of Azure, not per
// subscription, so the hash is 64 bits wide to make collisions with unrelated
// tenants negligible. A collision would fail vault creation and point the
// purge path at a vault belonging to someone else.
func keyVaultName(rgID string) string {
	h := sha256.Sum256([]byte(strings.ToLower(rgID)))
	return fmt.Sprintf("%s%x", keyVaultPrefix, h[:8]) // 8 bytes = 16 hex chars
}

// resourceGroupID returns the full ARM resource ID for a resource group.
func resourceGroupID(subscriptionID, rgName string) string {
	return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s", subscriptionID, rgName)
}

// keyVaultURL returns the HTTPS URL for the given Key Vault name.
func keyVaultURL(kvName string) string {
	return fmt.Sprintf("https://%s.vault.azure.net", kvName)
}

// sshPrivateKeySecretName is the name used for the SSH private key secret
// stored in each codebox's Key Vault.
//
//nolint:gosec // G101: this is the NAME of a Key Vault secret, not a credential.
const sshPrivateKeySecretName = "ssh-private-key"
