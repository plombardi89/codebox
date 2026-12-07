package azure

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// Discover enumerates the caller's codebox resource groups and reconstructs
// local state for each, recovering the SSH private key from its Key Vault.
func (a *azureProvider) Discover(ctx context.Context, cfg provider.Config) ([]provider.DiscoveredBox, error) {
	c, err := a.clientsFor(provider.Request{Config: cfg})
	if err != nil {
		return nil, err
	}

	identity, err := identityFromCredential(ctx, c.cred)
	if err != nil {
		return nil, fmt.Errorf("resolving Azure identity: %w", err)
	}

	a.log.Info("resolved user identity", "object_id", identity.ObjectID)

	var (
		found    []provider.DiscoveredBox
		failures []error
	)

	pager := c.groups.NewListPager(nil)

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

			// What marks the group as a box's -- the labels every
			// provider gives its resources -- must say so, or commands
			// on the adopted box would refuse it.
			keyID := tagValue(rg.Tags, provider.LabelKey)
			if !provider.OwnedBy(tagsOf(rg.Tags), name, keyID) {
				failures = append(failures, fmt.Errorf("%s: resource group %s is not tagged as box %q's "+
					"(%s=true, %s=%s, and its key's %s); not adopting it", name, *rg.Name, name,
					provider.LabelManaged, provider.LabelBox, name, provider.LabelKey))

				continue
			}

			a.log.Info("discovered codebox", "name", name, "resource_group", *rg.Name)

			box, err := a.syncBox(ctx, c, name, rg)
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", name, err))
				continue
			}

			box.KeyID = keyID
			found = append(found, box)
		}
	}

	// Per-box failures travel with the boxes that were found, so the caller
	// can adopt what it can and still report -- and exit non-zero for --
	// the rest.
	return found, errors.Join(failures...)
}

// codeboxNameFromRG reports whether a resource group is a codebox belonging to
// the given user, and returns the box name derived from it.
func codeboxNameFromRG(rg *armresources.ResourceGroup, userObjectID string, log *slog.Logger) (string, bool) {
	if rg == nil || rg.Name == nil {
		return "", false
	}

	if tagValue(rg.Tags, provider.LabelManaged) != "true" {
		return "", false
	}

	if tagValue(rg.Tags, tagUserID) != userObjectID {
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
	c *clients,
	name string,
	rg *armresources.ResourceGroup,
) (provider.DiscoveredBox, error) {
	rgName, tags := *rg.Name, rg.Tags

	kvName, privKeyPEM, err := a.fetchSSHPrivateKey(ctx, c.cred, resourceGroupID(c.subID, rgName))
	if err != nil {
		return provider.DiscoveredBox{}, err
	}

	vm, err := c.vms.Get(ctx, rgName, resourceName, &armcompute.VirtualMachinesClientGetOptions{
		Expand: to.Ptr(armcompute.InstanceViewTypesInstanceView),
	})
	if err != nil {
		return provider.DiscoveredBox{}, fmt.Errorf("getting VM: %w", err)
	}

	status := state.StatusUnknown
	if vm.Properties != nil && vm.Properties.InstanceView != nil {
		status = statusOf(extractPowerState(vm.Properties.InstanceView.Statuses))
	}

	// The image name is the community gallery image ID's segment after
	// "Images".
	var image string

	if p := vm.Properties; p != nil && p.StorageProfile != nil && p.StorageProfile.ImageReference != nil &&
		p.StorageProfile.ImageReference.CommunityGalleryImageID != nil {
		parts := strings.Split(*p.StorageProfile.ImageReference.CommunityGalleryImageID, "/")
		if i := slices.Index(parts, "Images"); i >= 0 && i+1 < len(parts) {
			image = parts[i+1]
		}
	}

	var ip string

	if status == state.StatusUp {
		// A running box with no IP cannot be reached, and the resulting
		// state would send the readiness probe to ":2222". Say so.
		ip, err = a.fetchPublicIP(ctx, c, rgName)
		if err != nil || ip == "" {
			a.log.Warn("box reports as running but has no reachable public IP address",
				"name", name, "resource_group", rgName, "error", err)

			status = state.StatusUnknown
		}
	}

	// Boxes are created on the tailnet unless asked otherwise, so that is
	// the mode assumed for a group without the tag.
	network := tagValue(tags, tagNetwork)
	if network != state.NetworkPublic {
		network = state.NetworkTailscale
	}

	now := time.Now()

	box := &state.Box{
		Name:     name,
		Provider: Name,
		Status:   status,
		VMID:     vmIDOf(&vm.VirtualMachine),
		IP:       ip,
		SSHPort:  state.DefaultSSHPort,
		Image:    image,
		Profile:  tagValue(tags, tagProfile),
		Network:  network,
		ProviderData: map[string]string{
			KeyResourceGroup:  rgName,
			KeyVMName:         resourceName,
			KeyKeyVaultName:   kvName,
			KeySubscriptionID: c.subID,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}

	// The region and size are what a rebuild must reuse. Without them, an
	// adopted box's 'up --recreate' would fall back to the defaults: a size
	// other than the box's, and a region its group is not in, which Azure
	// refuses.
	if rg.Location != nil {
		box.ProviderData[KeyLocation] = *rg.Location
	}

	if vm.Properties != nil && vm.Properties.HardwareProfile != nil && vm.Properties.HardwareProfile.VMSize != nil {
		box.ProviderData[KeyVMSize] = string(*vm.Properties.HardwareProfile.VMSize)
	}

	// The tag can be edited in the portal like any other, so it is used only
	// if it is a valid range, and only by a public box, the one kind that has
	// such a range.
	if cidr := tagValue(tags, tagSSHAllowCIDR); cidr != "" && network == state.NetworkPublic {
		if box.SSHAllowCIDR, err = provider.NormaliseCIDR(cidr); err != nil {
			a.log.Warn("ignoring the box's recorded SSH source range", "name", name, "error", err)
		}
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
	kvName = keyVaultName(rgID)

	a.log.Info("retrieving SSH key from Key Vault", "vault", kvName)

	secretClient, err := azsecrets.NewClient(keyVaultURL(kvName), cred, a.secretsOptions)
	if err != nil {
		return "", nil, fmt.Errorf("creating Key Vault secrets client: %w", err)
	}

	resp, err := secretClient.GetSecret(ctx, sshPrivateKeySecretName, "", nil)
	if err != nil {
		return "", nil, fmt.Errorf("retrieving SSH private key from Key Vault %s: %w", kvName, err)
	}

	if resp.Value == nil {
		return "", nil, fmt.Errorf("the SSH private key secret in Key Vault %s has no value", kvName)
	}

	return kvName, []byte(*resp.Value), nil
}
