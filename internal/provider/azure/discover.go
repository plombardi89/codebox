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
	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

// Discover enumerates the caller's codebox resource groups and reconstructs
// local state for each, recovering the SSH private key from its Key Vault.
//
// This lives with the provider rather than in the CLI because it is entirely
// Azure API logic. Previously it sat in internal/cli and duplicated this
// package's credential handling, subscription resolution, power-state mapping,
// Key Vault naming and resource-group prefix.
func (a *azureProvider) Discover(ctx context.Context, cfg provider.Config, dataDir string) ([]*state.Box, error) {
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
		found    []*state.Box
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

			box, err := a.syncBox(ctx, subID, cred, dataDir, name, *rg.Name, rg.Tags)
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", name, err))
				continue
			}

			found = append(found, box)
		}
	}

	if len(failures) > 0 && len(found) == 0 {
		return nil, errors.Join(failures...)
	}

	for _, err := range failures {
		a.log.Warn("could not discover box", "error", err)
	}

	return found, nil
}

// codeboxNameFromRG reports whether a resource group is a codebox belonging to
// the given user, and returns the box name derived from it.
func codeboxNameFromRG(rg *armresources.ResourceGroup, userObjectID string, log *slog.Logger) (string, bool) {
	if rg == nil || rg.Name == nil || rg.Tags == nil {
		return "", false
	}

	if azureutil.TagValue(rg.Tags, "codebox-managed") != "true" {
		return "", false
	}

	if azureutil.TagValue(rg.Tags, "codebox-user-id") != userObjectID {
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

// syncBox performs the full sync for a single Azure codebox: downloads the SSH
// key from Key Vault, queries VM state, and constructs a Box.
func (a *azureProvider) syncBox(
	ctx context.Context,
	subID string,
	cred azcore.TokenCredential,
	dataDir, name, rgName string,
	tags map[string]*string,
) (*state.Box, error) {
	log := a.log

	// 1. Ensure local directory structure exists.
	if err := datadir.EnsureBoxDir(dataDir, name); err != nil {
		return nil, fmt.Errorf("creating box directory: %w", err)
	}

	// 2. Retrieve SSH private key from Key Vault.
	rgID := azureutil.ResourceGroupID(subID, rgName)

	kvName, privKeyPEM, err := a.fetchSSHPrivateKey(ctx, cred, rgID)
	if err != nil {
		return nil, err
	}

	pubKey, err := sshkey.DerivePublicKey(privKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("deriving public key: %w", err)
	}

	sshDir := datadir.SSHDir(dataDir, name)
	if err := sshkey.WriteKeyPair(sshDir, privKeyPEM, pubKey); err != nil {
		return nil, fmt.Errorf("writing SSH keys: %w", err)
	}

	// 3. Query VM to get status, IP, and image.
	vmClient, err := armcompute.NewVirtualMachinesClient(subID, cred, a.clientOptions)
	if err != nil {
		return nil, fmt.Errorf("creating VM client: %w", err)
	}

	vm, err := vmClient.Get(ctx, rgName, "codebox", &armcompute.VirtualMachinesClientGetOptions{
		Expand: to.Ptr(armcompute.InstanceViewTypesInstanceView),
	})
	if err != nil {
		return nil, fmt.Errorf("getting VM: %w", err)
	}

	// Determine power state.
	status := state.StatusUnknown

	if vm.Properties != nil && vm.Properties.InstanceView != nil {
		powerState := azureutil.ExtractPowerState(vm.Properties.InstanceView.Statuses)
		switch powerState {
		case "running":
			status = state.StatusUp
		case "deallocated":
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
			return nil, fmt.Errorf("creating public IP client: %w", err)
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
	sshPort := parseSSHPortTag(azureutil.TagValue(tags, "codebox-ssh-port"), log)

	now := time.Now()

	return &state.Box{
		Name:     name,
		Provider: Name,
		Status:   status,
		IP:       ip,
		SSHPort:  sshPort,
		Image:    image,
		Profile:  azureutil.TagValue(tags, "codebox-profile"),
		ProviderData: map[string]string{
			KeyResourceGroup:  rgName,
			KeyVMName:         "codebox",
			KeyKeyVaultName:   kvName,
			KeySubscriptionID: subID,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

// fetchSSHPrivateKey retrieves a box's SSH private key from its Key Vault,
// returning the vault name that actually served it.
//
// Vault names are derived from a hash of the resource group ID. The hash was
// widened from 32 to 64 bits, so a vault created by an older codebox lives
// under the legacy name. The current name is tried first and the legacy name
// is used as a fallback, which keeps existing boxes recoverable.
func (a *azureProvider) fetchSSHPrivateKey(
	ctx context.Context,
	cred azcore.TokenCredential,
	rgID string,
) (kvName string, privKeyPEM []byte, err error) {
	log := a.log

	candidates := []struct {
		name   string
		legacy bool
	}{
		{name: azureutil.KeyVaultName(rgID)},
		{name: azureutil.LegacyKeyVaultName(rgID), legacy: true},
	}

	var errs []error

	for _, c := range candidates {
		log.Info("retrieving SSH key from Key Vault", "vault", c.name, "legacy_name", c.legacy)

		secretClient, clientErr := azsecrets.NewClient(azureutil.KeyVaultURL(c.name), cred, a.secretsOptions)
		if clientErr != nil {
			return "", nil, fmt.Errorf("creating Key Vault secrets client: %w", clientErr)
		}

		resp, getErr := secretClient.GetSecret(ctx, azureutil.SSHPrivateKeySecretName, "", nil)
		if getErr != nil {
			errs = append(errs, fmt.Errorf("vault %s: %w", c.name, getErr))
			continue
		}

		if resp.Value == nil {
			errs = append(errs, fmt.Errorf("vault %s: SSH private key secret has no value", c.name))
			continue
		}

		if c.legacy {
			log.Warn("found SSH key under the legacy Key Vault name; "+
				"recreate this box to migrate it to the current name", "vault", c.name)
		}

		return c.name, []byte(*resp.Value), nil
	}

	return "", nil, fmt.Errorf("retrieving SSH private key from Key Vault: %w", errors.Join(errs...))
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
