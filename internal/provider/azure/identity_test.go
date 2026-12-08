package azure

import (
	"context"
	"testing"
)

// TestIdentityFromCredential_RequiresTheObjectID ensures a token without the
// object ID is refused rather than read as "": ownership tags and checks
// compare it.
func TestIdentityFromCredential_RequiresTheObjectID(t *testing.T) {
	t.Parallel()

	for name, cred := range map[string]claimsCredential{
		"no oid": {"tid": "tenant"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := identityFromCredential(context.Background(), cred); err == nil {
				t.Error("identityFromCredential accepted the token")
			}
		})
	}
}
