package azure

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"
	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
)

// Defaults for the flags this provider registers.
const (
	DefaultVMSize   = "standard_d2ads_v6"
	DefaultLocation = "canadacentral"
	DefaultImage    = "Fedora-Cloud-45-x64"
)

// Config is the parsed Azure-specific configuration.
type Config struct {
	VMSize         string
	Location       string
	SubscriptionID string
	UseCLI         bool // authenticate with az against the resolved subscription

	// Image is the image the VM is created from, by its name in the Fedora
	// project's community gallery.
	Image string

	// VMSizeSet and LocationSet record whether the values were given
	// explicitly rather than defaulted, so an existing box's recorded
	// settings win over defaults but not over a deliberate choice.
	VMSizeSet   bool
	LocationSet bool

	// ImageSet records whether Image was given explicitly: a resume, which
	// keeps the VM's own image, refuses one that is not the VM's.
	ImageSet bool
}

func (cfg *Config) AccountKey() provider.AccountKey {
	return provider.AccountKey{Kind: Name, ID: strings.ToLower(cfg.SubscriptionID)}
}

func (cfg *Config) CreationDetails(box *provider.Box) []provider.Detail {
	size, region, err := settingsFor(cfg, box)
	if err != nil {
		return nil // The provider reports the conflict during its checks.
	}

	return []provider.Detail{
		{Label: "Region", Value: region},
		{Label: "Size", Value: size},
		{Label: "Disk", Value: fmt.Sprintf("%d GiB", osDiskSizeGB)},
	}
}

// Name implements provider.Provider.
func (a *azureProvider) Name() string { return Name }

// RegisterFlags implements provider.Provider.
func (a *azureProvider) RegisterFlags(fs *pflag.FlagSet) {
	fs.String("azure-vm-size", DefaultVMSize, "Azure VM size")
	fs.String("azure-location", DefaultLocation, "Azure region")
	fs.String("azure-image", DefaultImage, "Azure image, by its name in the Fedora project's community gallery")
	fs.String("azure-subscription-id", "", "Azure subscription ID or 'active' for the Azure CLI's current subscription")
}

// ParseConfig implements provider.Provider.
func (a *azureProvider) ParseConfig(fs *pflag.FlagSet, defaults provider.Settings, _ provider.Secrets) (provider.Config, error) {
	cfg := &Config{}

	for _, f := range []struct {
		name string
		dest *string
	}{
		{"azure-vm-size", &cfg.VMSize},
		{"azure-location", &cfg.Location},
		{"azure-image", &cfg.Image},
		{"azure-subscription-id", &cfg.SubscriptionID},
	} {
		v, err := fs.GetString(f.name)
		if err != nil {
			return nil, fmt.Errorf("reading --%s: %w", f.name, err)
		}

		if setting := defaults[strings.TrimPrefix(f.name, "azure-")]; setting != "" && !fs.Changed(f.name) {
			v = setting
		}

		*f.dest = v
	}

	// A subscription is an account boundary, not a creation default. A
	// selection flag must never redirect the other instances during discovery.
	if defaults != nil {
		cfg.SubscriptionID = defaults["subscription-id"]
	}

	cfg.UseCLI = cfg.SubscriptionID == ActiveSubscription
	if cfg.SubscriptionID == "" {
		cfg.SubscriptionID = os.Getenv("AZURE_SUBSCRIPTION_ID")
	}

	cfg.VMSizeSet = fs.Changed("azure-vm-size")
	cfg.LocationSet = fs.Changed("azure-location")
	cfg.ImageSet = fs.Changed("azure-image")

	return cfg, nil
}

// configOf returns cfg as this provider's configuration, or the defaults
// when a caller supplied none.
func configOf(cfg provider.Config) (*Config, error) {
	if cfg == nil {
		return &Config{VMSize: DefaultVMSize, Location: DefaultLocation, Image: DefaultImage}, nil
	}

	c, ok := cfg.(*Config)
	if !ok {
		return nil, fmt.Errorf("azure: unexpected config type %T", cfg)
	}

	return c, nil
}

// resolveSubscriptionID picks the subscription to operate in.
//
// The subscription Find found a box in always wins, because that is where
// its resources are. A flag that disagrees with it is an error, not a
// choice: in another subscription the box's resource group is not found, so
// 'rm' would take the box as gone already while its VM kept running.
//
// The flag, then the environment, apply to looking for boxes, and to boxes
// not yet created. With neither, this machine has no subscription to look
// in, and the provider is not configured (provider.ErrNotConfigured).
func resolveSubscriptionID(cfg *Config, box *provider.Box) (string, error) {
	flag := cfg.SubscriptionID
	if flag == ActiveSubscription || (cfg.UseCLI && !ValidSubscriptionID(flag)) {
		return "", errors.New("the active Azure CLI subscription has not been resolved")
	}

	if box != nil {
		if found := box.Resources[KeySubscriptionID]; found != "" {
			if flag != "" && !strings.EqualFold(flag, found) {
				return "", fmt.Errorf("box %q is in a different subscription; check the provider and --azure-subscription-id", box.Name)
			}

			return found, nil
		}
	}

	if flag != "" {
		return flag, nil
	}

	if id := os.Getenv("AZURE_SUBSCRIPTION_ID"); id != "" {
		return id, nil
	}

	return "", fmt.Errorf("%s is %w.\n\n  Set AZURE_SUBSCRIPTION_ID or pass --azure-subscription-id", Name, provider.ErrNotConfigured)
}

// clients holds the ARM clients for the subscription and credential a
// request resolves to.
type clients struct {
	subID string

	groups *armresources.ResourceGroupsClient
	vms    *armcompute.VirtualMachinesClient
	skus   *armcompute.ResourceSKUsClient
	images *armcompute.CommunityGalleryImagesClient
	vnets  *armnetwork.VirtualNetworksClient
	pips   *armnetwork.PublicIPAddressesClient
	nics   *armnetwork.InterfacesClient
}

// clientsForConfig resolves the configuration cfg, and builds the clients for
// looking for boxes with it.
func (a *azureProvider) clientsForConfig(cfg provider.Config) (*clients, error) {
	c, err := configOf(cfg)
	if err != nil {
		return nil, err
	}

	return a.clientsFor(c, nil)
}

// clientsFor resolves the subscription and credential for operating on box,
// nil for none, with cfg, and builds the clients every operation on it uses.
func (a *azureProvider) clientsFor(cfg *Config, box *provider.Box) (*clients, error) {
	subID, err := resolveSubscriptionID(cfg, box)
	if err != nil {
		return nil, err
	}

	cred, err := a.newCredential(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating Azure credential: %w", err)
	}

	compute, errCompute := armcompute.NewClientFactory(subID, cred, a.clientOptions)
	network, errNetwork := armnetwork.NewClientFactory(subID, cred, a.clientOptions)
	resources, errResources := armresources.NewClientFactory(subID, cred, a.clientOptions)

	if err := errors.Join(errCompute, errNetwork, errResources); err != nil {
		return nil, fmt.Errorf("creating Azure clients: %w", err)
	}

	return &clients{
		subID:  subID,
		groups: resources.NewResourceGroupsClient(),
		vms:    compute.NewVirtualMachinesClient(),
		skus:   compute.NewResourceSKUsClient(),
		images: compute.NewCommunityGalleryImagesClient(),
		vnets:  network.NewVirtualNetworksClient(),
		pips:   network.NewPublicIPAddressesClient(),
		nics:   network.NewInterfacesClient(),
	}, nil
}
