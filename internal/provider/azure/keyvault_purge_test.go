package azure

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault"
)

// TestVerifyVaultOwnership guards an irreversible operation. Key Vault names
// are globally unique across all of Azure and are derived from a hash, so a
// collision would otherwise make codebox permanently destroy a vault belonging
// to an unrelated tenant.
func TestVerifyVaultOwnership(t *testing.T) {
	t.Parallel()

	const rgID = "/subscriptions/sub1/resourceGroups/codebox-mybox"

	tests := []struct {
		name    string
		props   *armkeyvault.DeletedVaultProperties
		wantErr bool
	}{
		{
			name:  "vault in the expected resource group",
			props: &armkeyvault.DeletedVaultProperties{VaultID: to.Ptr(rgID + "/providers/Microsoft.KeyVault/vaults/cb-abc")},
		},
		{
			name:  "ARM id casing differs",
			props: &armkeyvault.DeletedVaultProperties{VaultID: to.Ptr("/SUBSCRIPTIONS/SUB1/RESOURCEGROUPS/CODEBOX-MYBOX/providers/Microsoft.KeyVault/vaults/cb-abc")},
		},
		{
			name:    "vault in a different resource group",
			props:   &armkeyvault.DeletedVaultProperties{VaultID: to.Ptr("/subscriptions/sub1/resourceGroups/someone-elses/providers/Microsoft.KeyVault/vaults/cb-abc")},
			wantErr: true,
		},
		{
			// A resource group whose name merely starts with the expected one
			// must not be accepted; the separator check prevents that.
			name:    "resource group name is a prefix of another",
			props:   &armkeyvault.DeletedVaultProperties{VaultID: to.Ptr(rgID + "-extra/providers/Microsoft.KeyVault/vaults/cb-abc")},
			wantErr: true,
		},
		{
			name:    "nil properties",
			props:   nil,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := verifyVaultOwnership(tt.props, "cb-abc", rgID)

			if (err != nil) != tt.wantErr {
				t.Errorf("verifyVaultOwnership() = %v, want error: %v", err, tt.wantErr)
			}
		})
	}
}
