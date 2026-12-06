package azureutil_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/plombardi89/codebox/internal/azureutil"
)

// claimsCredential returns an unsigned JWT carrying the given claims.
type claimsCredential map[string]string

func (c claimsCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	payload, err := json.Marshal(c)

	return azcore.AccessToken{Token: "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"}, err
}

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

			if _, err := azureutil.IdentityFromCredential(context.Background(), cred); err == nil {
				t.Error("IdentityFromCredential accepted the token")
			}
		})
	}
}
