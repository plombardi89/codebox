package azure

import (
	"strings"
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
		errHas  string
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
			errHas:  "collision",
		},
		{
			name:    "vault in a different subscription",
			props:   &armkeyvault.DeletedVaultProperties{VaultID: to.Ptr("/subscriptions/OTHER/resourceGroups/codebox-mybox/providers/Microsoft.KeyVault/vaults/cb-abc")},
			wantErr: true,
			errHas:  "collision",
		},
		{
			// A resource group whose name merely starts with the expected one
			// must not be accepted; the separator check prevents that.
			name:    "resource group name is a prefix of another",
			props:   &armkeyvault.DeletedVaultProperties{VaultID: to.Ptr(rgID + "-extra/providers/Microsoft.KeyVault/vaults/cb-abc")},
			wantErr: true,
			errHas:  "collision",
		},
		{
			name:    "nil properties",
			props:   nil,
			wantErr: true,
			errHas:  "did not report",
		},
		{
			name:    "nil vault id",
			props:   &armkeyvault.DeletedVaultProperties{},
			wantErr: true,
			errHas:  "did not report",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := verifyVaultOwnership(tt.props, "cb-abc", rgID)

			if tt.wantErr {
				if err == nil {
					t.Fatal("verifyVaultOwnership() = nil, want an error: a purge would destroy the wrong vault")
				}

				if !strings.Contains(err.Error(), tt.errHas) {
					t.Errorf("error = %q, want it to mention %q", err, tt.errHas)
				}

				return
			}

			if err != nil {
				t.Errorf("verifyVaultOwnership() = %v, want nil", err)
			}
		})
	}
}
