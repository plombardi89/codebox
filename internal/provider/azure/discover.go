package azure

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/plombardi89/codebox/internal/azureutil"
	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// Discover enumerates the caller's codebox resource groups and reconstructs
// local state for each, recovering the SSH private key from its Key Vault.
//
// This lives with the provider rather than in the CLI because it is entirely
// Azure API logic. Previously it sat in internal/cli and duplicated this
// package's credential handling, subscription resolution, power-state mapping,
// Key Vault naming and resource-group prefix.
func (a *azureProvider) Discover(ctx context.Context, cfg provider.Config) ([]provider.DiscoveredBox, error) {
	subID, cred, err := a.authFor(provider.Request{Config: cfg})
	if err != nil {
		return nil, err
	}

	identity, err := azureutil.IdentityFromCredential(ctx, cred)
	if err != nil {
		return nil, fmt.Errorf("resolving Azure identity: %w", err)
	}

	a.log.Info("resolved user identity", "object_id", identity.ObjectID)

	rgClient, err := armresources.NewResourceGroupsClient(subID, cred, a.clientOptions)
	if err != nil {
		return nil, fmt.Errorf("creating resource groups client: %w", err)
	}

	var (
		found    []provider.DiscoveredBox
		failures []error
	)

	pager := rgClient.NewListPager(nil)

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing resource groups: %w", err)
		}

		for _, rg := range page.Value {
			name, ok := codeboxNameFromRG(rg, identity.ObjectID, a.log)
			if !ok {
				continue
			}

			a.log.Info("discovered codebox", "name", name, "resource_group", *rg.Name)

			box, err := a.syncBox(ctx, subID, cred, name, rg)
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", name, err))
				continue
			}

			found = append(found, box)
		}
	}

	// Per-box failures travel with the boxes that were found, so the caller
	// can adopt what it can and still report -- and exit non-zero for --
	// the rest. Logging them here and returning success hid them.
	return found, errors.Join(failures...)
}

// codeboxNameFromRG reports whether a resource group is a codebox belonging to
// the given user, and returns the box name derived from it.
func codeboxNameFromRG(rg *armresources.ResourceGroup, userObjectID string, log *slog.Logger) (string, bool) {
	if rg == nil || rg.Name == nil || rg.Tags == nil {
		return "", false
	}

	if azureutil.TagValue(rg.Tags, tagManaged) != "true" {
		return "", false
	}

	if azureutil.TagValue(rg.Tags, tagUserID) != userObjectID {
		return "", false
	}

	name := strings.TrimPrefix(*rg.Name, rgPrefix)
	if name == *rg.Name {
		log.Debug("skipping resource group that does not follow the codebox naming convention", "name", *rg.Name)
		return "", false
	}

	// The name is derived from a cloud resource, not from local input, so it
	// can be anything Azure allows. Adopting one that codebox itself would
	// reject creates a local box that every other command refuses to operate
	// on, because argument validation rejects it.
	if err := boxname.Validate(name); err != nil {
		log.Warn("skipping resource group whose derived box name is not usable",
			"resource_group", *rg.Name, "error", err)

		return "", false
	}

	return name, true
}

// syncBox reconstructs a single Azure codebox: it fetches the SSH key from
// Key Vault and queries the VM's state. It writes nothing locally.
func (a *azureProvider) syncBox(
	ctx context.Context,
	subID string,
	cred azcore.TokenCredential,
	name string,
	rg *armresources.ResourceGroup,
) (provider.DiscoveredBox, error) {
	log := a.log
	rgName, tags := *rg.Name, rg.Tags

	rgID := azureutil.ResourceGroupID(subID, rgName)

	kvName, privKeyPEM, err := a.fetchSSHPrivateKey(ctx, cred, rgID)
	if err != nil {
		return provider.DiscoveredBox{}, err
	}

	// 3. Query VM to get status, IP, and image.
	vmClient, err := armcompute.NewVirtualMachinesClient(subID, cred, a.clientOptions)
	if err != nil {
		return provider.DiscoveredBox{}, fmt.Errorf("creating VM client: %w", err)
	}

	vm, err := vmClient.Get(ctx, rgName, boxVMName, &armcompute.VirtualMachinesClientGetOptions{
		Expand: to.Ptr(armcompute.InstanceViewTypesInstanceView),
	})
	if err != nil {
		return provider.DiscoveredBox{}, fmt.Errorf("getting VM: %w", err)
	}

	// Determine power state.
	status := state.StatusUnknown

	if vm.Properties != nil && vm.Properties.InstanceView != nil {
		powerState := azureutil.ExtractPowerState(vm.Properties.InstanceView.Statuses)
		switch powerState {
		case "running":
			status = state.StatusUp
		case "deallocated", "stopped":
			status = state.StatusDown
		}
	}

	// Determine image name.
	image := ""

	if vm.Properties != nil && vm.Properties.StorageProfile != nil && vm.Properties.StorageProfile.ImageReference != nil {
		ref := vm.Properties.StorageProfile.ImageReference
		if ref.CommunityGalleryImageID != nil {
			// Extract image name from community gallery path.
			parts := strings.Split(*ref.CommunityGalleryImageID, "/")
			for i, p := range parts {
				if p == "Images" && i+1 < len(parts) {
					image = parts[i+1]
					break
				}
			}
		}

		if image == "" && ref.Offer != nil {
			image = *ref.Offer
		}
	}

	// Fetch public IP if the VM is up.
	var ip string

	if status == state.StatusUp {
		pipClient, err := armnetwork.NewPublicIPAddressesClient(subID, cred, a.clientOptions)
		if err != nil {
			return provider.DiscoveredBox{}, fmt.Errorf("creating public IP client: %w", err)
		}

		pipResp, err := pipClient.Get(ctx, rgName, "codebox", nil)
		if err != nil {
			// A running box with no IP cannot be reached, and the resulting
			// state would send the readiness probe to ":2222". Say so.
			log.Warn("could not fetch public IP; the box will have no reachable address",
				"resource_group", rgName, "error", err)
		} else if pipResp.Properties != nil && pipResp.Properties.IPAddress != nil {
			ip = *pipResp.Properties.IPAddress
		}

		if ip == "" {
			log.Warn("box reports as running but has no public IP address", "name", name)

			status = state.StatusUnknown
		}
	}

	// 4. Read SSH port from resource group tag.
	sshPort := parseSSHPortTag(azureutil.TagValue(tags, tagSSHPort), log)

	// Boxes are created on the tailnet unless asked otherwise, so that is
	// the mode assumed for a group without the tag.
	network := azureutil.TagValue(tags, tagNetwork)
	if network != state.NetworkPublic {
		network = state.NetworkTailscale
	}

	now := time.Now()

	box := &state.Box{
		Name:     name,
		Provider: Name,
		Status:   status,
		IP:       ip,
		SSHPort:  sshPort,
		Image:    image,
		Profile:  azureutil.TagValue(tags, tagProfile),
		Network:  network,
		ProviderData: map[string]string{
			KeyResourceGroup:  rgName,
			KeyVMName:         boxVMName,
			KeyKeyVaultName:   kvName,
			KeySubscriptionID: subID,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}

	// The region and size are what a rebuild must reuse. Without them, an
	// adopted box's 'up --recreate' fell back to the defaults: a size other
	// than the box's, and a region its group is not in, which Azure refuses.
	if rg.Location != nil {
		box.ProviderData[KeyLocation] = *rg.Location
	}

	if vm.Properties != nil && vm.Properties.HardwareProfile != nil && vm.Properties.HardwareProfile.VMSize != nil {
		box.ProviderData[KeyVMSize] = string(*vm.Properties.HardwareProfile.VMSize)
	}

	return provider.DiscoveredBox{Box: box, PrivateKey: provider.NewSecret(string(privKeyPEM))}, nil
}

// fetchSSHPrivateKey retrieves a box's SSH private key from its Key Vault,
// returning the vault's name.
func (a *azureProvider) fetchSSHPrivateKey(
	ctx context.Context,
	cred azcore.TokenCredential,
	rgID string,
) (kvName string, privKeyPEM []byte, err error) {
	kvName = azureutil.KeyVaultName(rgID)

	a.log.Info("retrieving SSH key from Key Vault", "vault", kvName)

	secretClient, err := azsecrets.NewClient(azureutil.KeyVaultURL(kvName), cred, a.secretsOptions)
	if err != nil {
		return "", nil, fmt.Errorf("creating Key Vault secrets client: %w", err)
	}

	resp, err := secretClient.GetSecret(ctx, azureutil.SSHPrivateKeySecretName, "", nil)
	if err != nil {
		return "", nil, fmt.Errorf("retrieving SSH private key from Key Vault %s: %w", kvName, err)
	}

	if resp.Value == nil {
		return "", nil, fmt.Errorf("the SSH private key secret in Key Vault %s has no value", kvName)
	}

	return kvName, []byte(*resp.Value), nil
}

// parseSSHPortTag reads the SSH port from a resource group tag.
//
// fmt.Sscanf was previously used and silently accepted trailing garbage, so
// "2222abc" parsed as 2222 with no warning and "-1" produced "ssh -p -1".
func parseSSHPortTag(raw string, log *slog.Logger) int {
	if raw == "" {
		return state.DefaultSSHPort
	}

	port, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		log.Warn("could not parse SSH port tag, using default",
			"port_str", raw, "default", state.DefaultSSHPort, "error", err)

		return state.DefaultSSHPort
	}

	const maxPort = 65535

	if port < 1 || port > maxPort {
		log.Warn("SSH port tag out of range, using default",
			"port", port, "default", state.DefaultSSHPort)

		return state.DefaultSSHPort
	}

	return port
}
