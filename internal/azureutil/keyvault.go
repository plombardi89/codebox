// Package azureutil holds small helpers shared by the Azure provider and the
// Azure discovery path.
package azureutil

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// namePrefix is prepended to every generated Key Vault name.
const namePrefix = "cb-"

// KeyVaultName returns a deterministic Key Vault name derived from the full
// ARM resource group ID. The ID is normalised to lowercase before hashing so
// the result is stable across case variations.
//
// Format: "cb-" + first 16 hex chars of SHA-256 = 19 characters, within the
// 3-24 character Azure Key Vault name limit.
//
// Key Vault names are globally unique across all of Azure, not per
// subscription, so the hash must be wide enough to make collisions with
// unrelated tenants negligible. 64 bits gives that margin; an earlier version
// used 32 bits, where a collision becomes likely at a few tens of thousands of
// vaults platform-wide. A collision is not merely inconvenient: vault creation
// fails, and the purge path would target a vault belonging to someone else.
func KeyVaultName(resourceGroupID string) string {
	h := sha256.Sum256([]byte(strings.ToLower(resourceGroupID)))
	return fmt.Sprintf("%s%x", namePrefix, h[:8]) // 8 bytes = 16 hex chars
}

// LegacyKeyVaultName returns the 32-bit name format used before the width was
// increased.
//
// Read paths should fall back to this so that vaults created by an earlier
// version of codebox remain discoverable. Nothing should create new vaults
// with this name.
func LegacyKeyVaultName(resourceGroupID string) string {
	h := sha256.Sum256([]byte(strings.ToLower(resourceGroupID)))
	return fmt.Sprintf("%s%x", namePrefix, h[:4]) // 4 bytes = 8 hex chars
}

// KeyVaultURL returns the HTTPS URL for the given Key Vault name.
func KeyVaultURL(kvName string) string {
	return fmt.Sprintf("https://%s.vault.azure.net", kvName)
}

// SSHPrivateKeySecretName is the name used for the SSH private key secret
// stored in each codebox's Key Vault.
//
//nolint:gosec // G101: this is the NAME of a Key Vault secret, not a credential.
const SSHPrivateKeySecretName = "ssh-private-key"
