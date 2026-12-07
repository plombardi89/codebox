package azure

import (
	"context"
	"testing"
)

// TestIdentityFromCredential_RequiresBothIDs ensures a token missing either
// ID is refused rather than read as "": ownership tags and checks compare
// the object ID, and the Key Vault's access policy names the tenant.
func TestIdentityFromCredential_RequiresBothIDs(t *testing.T) {
	t.Parallel()

	for name, cred := range map[string]claimsCredential{
		"no oid": {"tid": "tenant"},
		"no tid": {"oid": "object"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := identityFromCredential(context.Background(), cred); err == nil {
				t.Error("identityFromCredential accepted the token")
			}
		})
	}
}
