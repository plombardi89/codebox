package azure

import (
	"fmt"
	"os"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// Defaults for the flags this provider registers.
const (
	DefaultVMSize   = "standard_d2ads_v6"
	DefaultLocation = "canadacentral"
)

// Config is the parsed Azure-specific configuration.
type Config struct {
	VMSize         string
	Location       string
	SubscriptionID string

	// VMSizeSet and LocationSet record whether the values were given
	// explicitly rather than defaulted, so an existing box's recorded
	// settings win over defaults but not over a deliberate choice.
	VMSizeSet   bool
	LocationSet bool
}

// EscrowsPrivateKey implements provider.KeyEscrower. Azure stores the key in
// Key Vault so a box can be adopted from another machine.
func (a *azureProvider) EscrowsPrivateKey() bool { return true }

// Name implements provider.Provider.
func (a *azureProvider) Name() string { return Name }

// RegisterFlags implements provider.Provider.
func (a *azureProvider) RegisterFlags(fs *pflag.FlagSet) {
	fs.String("azure-vm-size", DefaultVMSize, "Azure VM size")
	fs.String("azure-location", DefaultLocation, "Azure region")
	fs.String("azure-subscription-id", "", "Azure subscription ID (overrides AZURE_SUBSCRIPTION_ID)")
}

// ParseConfig implements provider.Provider.
func (a *azureProvider) ParseConfig(fs *pflag.FlagSet) (provider.Config, error) {
	cfg := &Config{}

	for _, f := range []struct {
		name string
		dest *string
	}{
		{"azure-vm-size", &cfg.VMSize},
		{"azure-location", &cfg.Location},
		{"azure-subscription-id", &cfg.SubscriptionID},
	} {
		v, err := fs.GetString(f.name)
		if err != nil {
			return nil, fmt.Errorf("reading --%s: %w", f.name, err)
		}

		*f.dest = v
	}

	cfg.VMSizeSet = fs.Changed("azure-vm-size")
	cfg.LocationSet = fs.Changed("azure-location")

	return cfg, nil
}

// configFrom extracts this provider's configuration from a request, falling
// back to defaults when a caller supplied none.
func configFrom(req provider.Request) (*Config, error) {
	if req.Config == nil {
		return &Config{VMSize: DefaultVMSize, Location: DefaultLocation}, nil
	}

	cfg, ok := req.Config.(*Config)
	if !ok {
		return nil, fmt.Errorf("azure: unexpected config type %T", req.Config)
	}

	return cfg, nil
}

// resolveSubscriptionID picks the subscription to operate in.
//
// A box's recorded subscription always wins, because that is where its
// resources are. Letting the flag override it meant 'rm --azure-subscription-id
// <other>' got a 404 for the resource group, treated that as "already gone",
// and deleted the local state while the real group kept running. A flag that
// disagrees with the recorded value is therefore an error, not a choice.
//
// The flag, then the environment, apply only to boxes not yet created.
func resolveSubscriptionID(cfg *Config, st *state.Box) (string, error) {
	var flag string
	if cfg != nil {
		flag = cfg.SubscriptionID
	}

	if st != nil {
		if recorded := st.ProviderData[KeySubscriptionID]; recorded != "" {
			if flag != "" && !strings.EqualFold(flag, recorded) {
				return "", fmt.Errorf(
					"box %q lives in subscription %s, but --azure-subscription-id is %s; "+
						"omit the flag to operate on this box", st.Name, recorded, flag)
			}

			return recorded, nil
		}
	}

	if flag != "" {
		return flag, nil
	}

	if id := os.Getenv("AZURE_SUBSCRIPTION_ID"); id != "" {
		return id, nil
	}

	return "", fmt.Errorf("azure subscription ID is required: use --azure-subscription-id or set AZURE_SUBSCRIPTION_ID")
}

// authFor resolves the subscription and credential for a request.
//
// The credential is returned as the azcore.TokenCredential interface, and is
// built through the provider's newCredential field, so a test can substitute
// a fake without reaching the real Azure identity chain.
func (a *azureProvider) authFor(req provider.Request) (string, azcore.TokenCredential, error) {
	cfg, err := configFrom(req)
	if err != nil {
		return "", nil, err
	}

	subID, err := resolveSubscriptionID(cfg, req.Box)
	if err != nil {
		return "", nil, err
	}

	newCred := a.newCredential
	if newCred == nil {
		newCred = defaultCredential
	}

	cred, err := newCred()
	if err != nil {
		return "", nil, fmt.Errorf("creating Azure credential: %w", err)
	}

	return subID, cred, nil
}

// defaultCredential resolves credentials through the standard Azure chain.
func defaultCredential() (azcore.TokenCredential, error) {
	return azidentity.NewDefaultAzureCredential(nil)
}
