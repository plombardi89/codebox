package azure

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"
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
	flag := cfg.SubscriptionID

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

// clients holds the ARM clients for the subscription and credential a
// request resolves to.
type clients struct {
	subID string
	cred  azcore.TokenCredential

	groups *armresources.ResourceGroupsClient
	vms    *armcompute.VirtualMachinesClient
	disks  *armcompute.DisksClient
	nsgs   *armnetwork.SecurityGroupsClient
	vnets  *armnetwork.VirtualNetworksClient
	pips   *armnetwork.PublicIPAddressesClient
	nics   *armnetwork.InterfacesClient
	vaults *armkeyvault.VaultsClient
}

// clientsFor resolves the subscription and credential for a request, and
// builds the clients every operation on it uses.
func (a *azureProvider) clientsFor(req provider.Request) (*clients, error) {
	cfg, err := configFrom(req)
	if err != nil {
		return nil, err
	}

	subID, err := resolveSubscriptionID(cfg, req.Box)
	if err != nil {
		return nil, err
	}

	cred, err := a.newCredential()
	if err != nil {
		return nil, fmt.Errorf("creating Azure credential: %w", err)
	}

	compute, errCompute := armcompute.NewClientFactory(subID, cred, a.clientOptions)
	network, errNetwork := armnetwork.NewClientFactory(subID, cred, a.clientOptions)
	resources, errResources := armresources.NewClientFactory(subID, cred, a.clientOptions)
	keyvault, errKeyVault := armkeyvault.NewClientFactory(subID, cred, a.clientOptions)

	if err := errors.Join(errCompute, errNetwork, errResources, errKeyVault); err != nil {
		return nil, fmt.Errorf("creating Azure clients: %w", err)
	}

	return &clients{
		subID:  subID,
		cred:   cred,
		groups: resources.NewResourceGroupsClient(),
		vms:    compute.NewVirtualMachinesClient(),
		disks:  compute.NewDisksClient(),
		nsgs:   network.NewSecurityGroupsClient(),
		vnets:  network.NewVirtualNetworksClient(),
		pips:   network.NewPublicIPAddressesClient(),
		nics:   network.NewInterfacesClient(),
		vaults: keyvault.NewVaultsClient(),
	}, nil
}
