package azure

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// isNotFound reports whether err is an Azure API 404 Not Found response.
func isNotFound(err error) bool {
	var respErr *azcore.ResponseError

	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound
}

// errVMNotFound is returned by resumeExistingVM when the VM recorded in state
// no longer exists in Azure (e.g. manually deleted). The caller falls through
// to the full create path.
var errVMNotFound = errors.New("VM not found")

// Provider data keys persisted in Box.ProviderData.
const (
	KeyResourceGroup  = "resource_group"
	KeyVMName         = "vm_name"
	KeyKeyVaultName   = "key_vault_name"
	KeySubscriptionID = "subscription_id"
	KeyLocation       = "location"
	KeyVMSize         = "vm_size"
)

// Name is the identifier under which this provider is registered and the
// value accepted by the --provider flag.
const Name = "azure"

// rgPrefix is prepended to a box name to form its resource group name.
const rgPrefix = boxname.HostPrefix

// boxVMName is the name of the single VM in each box's resource group.
const boxVMName = "codebox"

// Resource group tags codebox reads and writes.
const (
	tagManaged = "codebox-managed"
	tagUserID  = "codebox-user-id"
	tagNetwork = "codebox-network"
	tagProfile = "codebox-profile"

	// tagKey identifies the box's key pair (see provider.KeyID), telling a
	// box's group apart from that of a same-named box on another machine.
	tagKey = "codebox-key"
)

// New returns a new Azure provider that logs to log.
func New(log *slog.Logger) provider.Provider {
	return &azureProvider{log: log}
}

// azureProvider implements provider.Provider using the Azure SDK.
type azureProvider struct {
	log *slog.Logger

	// newCredential builds the credential used for every API call. It is a
	// field so tests can substitute a fake; production wiring leaves it nil
	// and the default chain is used.
	newCredential func() (azcore.TokenCredential, error)

	// clientOptions and secretsOptions are passed to every SDK client. Tests
	// set them to route requests to in-memory fakes; production leaves them
	// nil, which selects the SDK defaults.
	clientOptions  *arm.ClientOptions
	secretsOptions *azsecrets.ClientOptions

	// timing overrides polling intervals and deadlines. The zero value
	// selects the production defaults.
	timing timing
}

// timing holds the intervals and deadlines the provider polls with.
type timing struct {
	powerPoll     time.Duration
	powerDeadline time.Duration

	// lroPoll is how often long-running operations are polled. Zero leaves
	// the SDK default, which honours the service's Retry-After.
	lroPoll time.Duration
}

// pollOptions returns the options for polling a long-running operation.
func (a *azureProvider) pollOptions() *runtime.PollUntilDoneOptions {
	if a.timing.lroPoll == 0 {
		return nil
	}

	return &runtime.PollUntilDoneOptions{Frequency: a.timing.lroPoll}
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}

	return def
}

func (a *azureProvider) Up(ctx context.Context, req provider.Request) error {
	st := req.Box

	cfg, err := configFrom(req)
	if err != nil {
		return err
	}

	subID, cred, err := a.authFor(req)
	if err != nil {
		return err
	}

	vmSize, location, err := settingsFor(cfg, st)
	if err != nil {
		return err
	}

	rgName := rgPrefix + st.Name

	// Idempotency: if we already have a VM, check its state.
	if rg, ok := st.ProviderData[KeyResourceGroup]; ok {
		if vmName, ok2 := st.ProviderData[KeyVMName]; ok2 {
			err := a.resumeExistingVM(ctx, subID, cred, st, rg, vmName)
			if err == nil {
				return nil
			}

			if !errors.Is(err, errVMNotFound) {
				return err
			}

			// VM was deleted externally; fall through to recreate it.
			// All Azure create calls use BeginCreateOrUpdate, so existing
			// resources (RG, VNet, NSG, PIP, NIC, Key Vault) are no-ops.
			a.log.Info("recreating VM within existing resource group", "resource_group", rg)
		}
	}

	// No existing VM -- create from scratch, which needs the full create
	// request the caller only builds when told to.
	if req.UserData.IsZero() {
		return provider.ErrNeedsCreate
	}

	keyID, err := provider.KeyID(req.SSHPublicKey)
	if err != nil {
		return err
	}

	groupLocation, err := a.claimResourceGroup(ctx, subID, cred, st, rgName, keyID)
	if err != nil {
		return err
	}

	// An existing group's region is the one its resources must use.
	if groupLocation != "" && !strings.EqualFold(groupLocation, location) {
		if cfg.LocationSet {
			return fmt.Errorf("box %q lives in %s and cannot be moved to %s; delete it with 'codebox rm' "+
				"and create it again to change region", st.Name, groupLocation, cfg.Location)
		}

		location = groupLocation
	}

	st.EnsureProviderData()

	// Record where the box's resources live before creating any of them.
	// Every resource goes into this one group, so with it recorded an
	// interrupted or failed create can always be cleaned up by 'rm'.
	st.ProviderData[KeySubscriptionID] = subID
	st.ProviderData[KeyResourceGroup] = rgName
	st.ProviderData[KeyVMSize] = vmSize

	a.log.Info("creating resource group", "name", rgName, "location", location)

	identity, nsgResp, err := a.createNetworkPrereqs(ctx, subID, cred, st, rgName, location, keyID, req.AllowedSSHCIDRs)
	if err != nil {
		return err
	}

	// The location is recorded only once the group exists there. Recorded
	// before, a create Azure refused -- for a region the group was not in --
	// pinned the box to that region, and every later attempt was refused as
	// a move.
	st.ProviderData[KeyLocation] = location

	subnetID, err := a.createVNet(ctx, subID, cred, rgName, location)
	if err != nil {
		return err
	}

	pipResp, err := a.createPublicIP(ctx, subID, cred, rgName, location)
	if err != nil {
		return err
	}

	// These IDs are dereferenced by the calls below. A nil NSG ID in
	// particular would silently produce a NIC with no security group, and
	// therefore a VM with no SSH firewall rule at all.
	if err := requireID(nsgResp.ID, "network security group"); err != nil {
		return err
	}

	if err := requireID(pipResp.ID, "public IP"); err != nil {
		return err
	}

	nicResp, err := a.createNIC(ctx, subID, cred, rgName, location, nsgResp.ID, subnetID, pipResp.ID)
	if err != nil {
		return err
	}

	if err := requireID(nicResp.ID, "network interface"); err != nil {
		return err
	}

	// The Key Vault comes before the VM: it is the step most likely to fail
	// (name conflicts, purge refusals, permissions), and failing after the
	// VM exists would leave the most expensive resource running for a box
	// that never finished being created.
	kvName, err := a.createKeyVaultAndStoreKey(ctx, subID, cred, identity, rgName, location, req.SSHPrivateKey.Reveal())
	if err != nil {
		return err
	}

	st.ProviderData[KeyKeyVaultName] = kvName

	userData := base64.StdEncoding.EncodeToString([]byte(req.UserData.Reveal()))
	if err := a.createVM(ctx, subID, cred, st, rgName, location, vmSize, req.SSHPublicKey, userData, nicResp.ID); err != nil {
		return err
	}

	// Re-fetch public IP to get assigned address.
	ip, err := a.fetchPublicIP(ctx, subID, cred, rgName)
	if err != nil {
		return fmt.Errorf("fetching public IP: %w", err)
	}

	st.SetUp(ip)
	st.Image = "Fedora-Cloud-43-x64"
	a.log.Debug("VM created", "resource_group", rgName, "ip", st.IP)

	return nil
}

// settingsFor resolves the VM size and location for creating a box's VM.
//
// A box rebuilt inside its existing resource group -- by --recreate, or after
// its VM was deleted out of band -- must stay in the group's region: Azure
// rejects resources whose location differs from an existing group's. Those
// settings were not recorded, so rebuilding a box created with
// --azure-location used to fail unless the flag was repeated, and its VM size
// silently reverted to the default.
//
// The recorded location therefore always applies, and choosing a different
// one explicitly is an error. The recorded size applies unless a size is
// given explicitly, which is how a box is resized on --recreate.
func settingsFor(cfg *Config, st *state.Box) (vmSize, location string, err error) {
	vmSize, location = cfg.VMSize, cfg.Location

	if rec := st.ProviderData[KeyLocation]; rec != "" {
		if cfg.LocationSet && !strings.EqualFold(cfg.Location, rec) {
			return "", "", fmt.Errorf(
				"box %q lives in %s and cannot be moved to %s; delete it with 'codebox rm' and create it again "+
					"to change region", st.Name, rec, cfg.Location)
		}

		location = rec
	}

	if rec := st.ProviderData[KeyVMSize]; rec != "" && !cfg.VMSizeSet {
		vmSize = rec
	}

	return vmSize, location, nil
}

// requireProviderData reads a required entry from Box.ProviderData.
//
// The ARM SDK rejects empty resource names with messages like "parameter
// resourceGroupName cannot be empty", which tells the user nothing. A box can
// legitimately have no recorded resources if creation failed before they were
// persisted, so say that instead.
func requireProviderData(st *state.Box, key, description string) (string, error) {
	v := st.ProviderData[key]
	if v == "" {
		return "", fmt.Errorf(
			"box %q has no %s recorded in its local state; "+
				"its cloud resources may never have finished being created", st.Name, description,
		)
	}

	return v, nil
}

// requireID validates that Azure returned an ID for a resource it reported as
// created. The ARM SDK models every field as a pointer, so a partial response
// would otherwise surface as a nil-pointer panic deep in a later call.
func requireID(id *string, resource string) error {
	if id == nil || *id == "" {
		return fmt.Errorf("the %s was reported as created but Azure returned no resource ID", resource)
	}

	return nil
}

// resumeExistingVM handles the idempotent Up() path when a VM already exists.
func (a *azureProvider) resumeExistingVM(ctx context.Context, subID string, cred azcore.TokenCredential, st *state.Box, rg, vmName string) error {
	a.log.Debug("existing VM found in state", "resource_group", rg, "vm_name", vmName)

	vmClient, err := armcompute.NewVirtualMachinesClient(subID, cred, a.clientOptions)
	if err != nil {
		return fmt.Errorf("creating VM client: %w", err)
	}

	resp, err := vmClient.InstanceView(ctx, rg, vmName, nil)
	if err != nil {
		if isNotFound(err) {
			a.log.Info("VM recorded in state no longer exists, will recreate", "resource_group", rg, "vm_name", vmName)
			return errVMNotFound
		}

		return fmt.Errorf("getting VM instance view: %w", err)
	}

	if err := provisioningFailure(vmName, resp.Statuses); err != nil {
		return err
	}

	powerState := extractPowerState(resp.Statuses)

	switch powerState {
	case "starting", "stopping", "deallocating", "unknown":
		// Transient states settle on their own. Failing here turned an
		// 'up' issued shortly after a 'down' into a hard error the user
		// would simply retry. "unknown" is what a VM still being
		// provisioned reports -- the case after an interrupted create.
		a.log.Info("waiting for VM to settle", "name", st.Name, "power_state", powerState)

		powerState, err = a.waitForStablePowerState(ctx, vmClient, rg, vmName)
		if err != nil {
			return err
		}
	}

	switch powerState {
	case "running":
		a.log.Debug("VM running", "name", st.Name)

	case "deallocated", "stopped":
		// "stopped" is a stable state, not a transient one: it is what a
		// guest 'poweroff' or 'az vm stop' leaves behind, and the VM is
		// still allocated and billed. Waiting for it to change used to
		// burn the full timeout and then fail.
		a.log.Info("starting VM", "name", st.Name, "power_state", powerState)

		poller, err := vmClient.BeginStart(ctx, rg, vmName, nil)
		if err != nil {
			return fmt.Errorf("starting VM: %w", err)
		}

		if _, err := poller.PollUntilDone(ctx, a.pollOptions()); err != nil {
			return fmt.Errorf("waiting for VM start: %w", err)
		}

	default:
		return fmt.Errorf("VM is in unexpected power state: %s", powerState)
	}

	ip, err := a.fetchPublicIP(ctx, subID, cred, rg)
	if err != nil {
		return fmt.Errorf("fetching public IP: %w", err)
	}

	st.SetUp(ip)

	return nil
}

// extractPowerState finds the PowerState from a list of instance view statuses.
// Azure power state codes look like "PowerState/running", "PowerState/deallocated", etc.
func extractPowerState(statuses []*armcompute.InstanceViewStatus) string {
	for _, s := range statuses {
		if s.Code == nil {
			continue
		}

		if strings.HasPrefix(*s.Code, "PowerState/") {
			return strings.TrimPrefix(*s.Code, "PowerState/")
		}
	}

	return "unknown"
}

// provisioningFailure returns an error if a VM's instance view reports that
// it was never provisioned.
//
// A VM whose create Azure accepted but could not complete -- an allocation
// failure, say -- has no power state, which reads as "unknown", a state a VM
// still being provisioned also reports. Waiting for it to settle cost the
// full timeout on every 'up' and then hid the cause.
//
// Only a VM with no power state counts. The provisioning state records the
// last operation, so a failed start of a deallocated VM -- a region short of
// capacity -- leaves "failed" beside a perfectly good "deallocated", and that
// VM needs a retry, not a --recreate that destroys its disk.
func provisioningFailure(vmName string, statuses []*armcompute.InstanceViewStatus) error {
	if extractPowerState(statuses) != "unknown" {
		return nil
	}

	for _, s := range statuses {
		if s == nil || s.Code == nil ||
			!strings.HasPrefix(strings.ToLower(*s.Code), "provisioningstate/failed") {
			continue
		}

		detail := *s.Code

		for _, d := range []*string{s.DisplayStatus, s.Message} {
			if d != nil && *d != "" {
				detail += ": " + *d
			}
		}

		return fmt.Errorf("VM %s failed to provision (%s); create it again with 'codebox up --recreate'",
			vmName, detail)
	}

	return nil
}

// waitForStablePowerState polls until a VM leaves a transient power state,
// returning the settled state.
func (a *azureProvider) waitForStablePowerState(
	ctx context.Context, vmClient *armcompute.VirtualMachinesClient, rg, vmName string,
) (string, error) {
	pollInterval := orDefault(a.timing.powerPoll, 5*time.Second)
	maxWait := orDefault(a.timing.powerDeadline, 5*time.Minute)

	deadline := time.Now().Add(maxWait)

	for {
		resp, err := vmClient.InstanceView(ctx, rg, vmName, nil)
		if err != nil {
			if isNotFound(err) {
				return "", errVMNotFound
			}

			return "", fmt.Errorf("getting VM instance view: %w", err)
		}

		if err := provisioningFailure(vmName, resp.Statuses); err != nil {
			return "", err
		}

		switch powerState := extractPowerState(resp.Statuses); powerState {
		case "running", "deallocated", "stopped":
			return powerState, nil
		}

		if time.Now().After(deadline) {
			return "", fmt.Errorf("VM %s did not reach a stable power state within %s", vmName, maxWait)
		}

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// claimResourceGroup checks that a box may create its resources in rgName,
// and returns the group's region if the group already exists.
//
// The group's name comes from the box's name alone, and box names are only
// unique per data directory: another machine may own a box of the same name
// in the subscription. Creating into its group overwrote that box's tags,
// firewall rule and escrowed key, and recorded the group as this box's, so
// that 'codebox rm' here then deleted the other box outright. An existing
// group is used only if this box has already recorded it, or its tags carry
// this box's key.
func (a *azureProvider) claimResourceGroup(
	ctx context.Context, subID string, cred azcore.TokenCredential, st *state.Box, rgName, keyID string,
) (string, error) {
	rgClient, err := armresources.NewResourceGroupsClient(subID, cred, a.clientOptions)
	if err != nil {
		return "", fmt.Errorf("creating resource groups client: %w", err)
	}

	resp, err := rgClient.Get(ctx, rgName, nil)

	switch {
	case isNotFound(err):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("looking up resource group %s: %w", rgName, err)
	}

	if st.ProviderData[KeyResourceGroup] != rgName && !taggedWithKey(resp.Tags, keyID) {
		return "", fmt.Errorf("resource group %s already exists and was not created for this box; it may belong "+
			"to a box named %q on another machine. Adopt that box with 'codebox sync --provider azure', "+
			"or choose another name", rgName, st.Name)
	}

	if resp.Location == nil {
		return "", nil
	}

	return *resp.Location, nil
}

// tagValue returns the string value of an Azure resource tag, or "" if the tag
// is missing or nil.
func tagValue(tags map[string]*string, key string) string {
	if v, ok := tags[key]; ok && v != nil {
		return *v
	}

	return ""
}

// taggedWithKey reports whether a resource group's tags mark it as created by
// codebox for the box whose key has the given ID.
func taggedWithKey(tags map[string]*string, keyID string) bool {
	return keyID != "" &&
		tagValue(tags, tagManaged) == "true" &&
		tagValue(tags, tagKey) == keyID
}

// createNetworkPrereqs creates the resource group, resolves the user identity,
// and creates the NSG. It returns the identity info and NSG response.
func (a *azureProvider) createNetworkPrereqs(
	ctx context.Context, subID string, cred azcore.TokenCredential, st *state.Box,
	rgName, location, keyID string, allowedSSH []string,
) (*identityInfo, armnetwork.SecurityGroupsClientCreateOrUpdateResponse, error) {
	var nsgResp armnetwork.SecurityGroupsClientCreateOrUpdateResponse

	rgClient, err := armresources.NewResourceGroupsClient(subID, cred, a.clientOptions)
	if err != nil {
		return nil, nsgResp, fmt.Errorf("creating resource groups client: %w", err)
	}

	identity, err := identityFromCredential(ctx, cred)
	if err != nil {
		return nil, nsgResp, fmt.Errorf("resolving Azure identity: %w", err)
	}

	// The tags are what 'codebox sync' rebuilds a box's local state from on
	// another machine, so everything needed to reach the box is recorded:
	// without the network mode, an adopted tailnet box was dialled on its
	// public IP, which its firewall denies.
	tags := map[string]*string{
		tagManaged: to.Ptr("true"),
		tagUserID:  to.Ptr(identity.ObjectID),
		tagNetwork: to.Ptr(st.Network),
		tagKey:     to.Ptr(keyID),
	}

	if st.Profile != "" {
		tags[tagProfile] = to.Ptr(st.Profile)
	}

	_, err = rgClient.CreateOrUpdate(ctx, rgName, armresources.ResourceGroup{
		Location: to.Ptr(location),
		Tags:     tags,
	}, nil)
	if err != nil {
		return nil, nsgResp, fmt.Errorf("creating resource group: %w", err)
	}

	// The NSG permits inbound SSH only from allowedSSH, which is empty by
	// default: boxes are reached over Tailscale.
	a.log.Info("creating NSG", "name", nsgName, "resource_group", rgName, "allowed_ssh", allowedSSH)

	nsgClient, err := armnetwork.NewSecurityGroupsClient(subID, cred, a.clientOptions)
	if err != nil {
		return nil, nsgResp, fmt.Errorf("creating NSG client: %w", err)
	}

	// When the VM is rebuilt inside an existing group, the NSG already
	// exists. Writing only the SSH rule replaced the whole rule collection,
	// deleting every rule an operator had added. Keep those, and reset only
	// codebox's own SSH rule to what this box's network mode calls for.
	var existing *armnetwork.SecurityGroup

	switch resp, err := nsgClient.Get(ctx, rgName, nsgName, nil); {
	case err == nil:
		existing = &resp.SecurityGroup
	case !isNotFound(err):
		return nil, nsgResp, fmt.Errorf("reading network security group: %w", err)
	}

	nsgPoller, err := nsgClient.BeginCreateOrUpdate(ctx, rgName, nsgName, armnetwork.SecurityGroup{
		Location: to.Ptr(location),
		Properties: &armnetwork.SecurityGroupPropertiesFormat{
			SecurityRules: mergeSSHRules(existing, allowedSSH),
		},
	}, nil)
	if err != nil {
		return nil, nsgResp, fmt.Errorf("creating NSG: %w", err)
	}

	nsgResp, err = nsgPoller.PollUntilDone(ctx, a.pollOptions())
	if err != nil {
		return nil, nsgResp, fmt.Errorf("waiting for NSG creation: %w", err)
	}

	return identity, nsgResp, nil
}

// createVNet creates a virtual network with a default subnet and returns the subnet ID.
func (a *azureProvider) createVNet(ctx context.Context, subID string, cred azcore.TokenCredential, rgName, location string) (string, error) {
	a.log.Info("creating VNet", "name", "codebox", "resource_group", rgName)

	vnetClient, err := armnetwork.NewVirtualNetworksClient(subID, cred, a.clientOptions)
	if err != nil {
		return "", fmt.Errorf("creating VNet client: %w", err)
	}

	vnetPoller, err := vnetClient.BeginCreateOrUpdate(ctx, rgName, "codebox", armnetwork.VirtualNetwork{
		Location: to.Ptr(location),
		Properties: &armnetwork.VirtualNetworkPropertiesFormat{
			AddressSpace: &armnetwork.AddressSpace{
				AddressPrefixes: []*string{to.Ptr("10.0.0.0/16")},
			},
			Subnets: []*armnetwork.Subnet{
				{
					Name: to.Ptr("default"),
					Properties: &armnetwork.SubnetPropertiesFormat{
						AddressPrefix: to.Ptr("10.0.0.0/24"),
					},
				},
			},
		},
	}, nil)
	if err != nil {
		return "", fmt.Errorf("creating VNet: %w", err)
	}

	vnetResp, err := vnetPoller.PollUntilDone(ctx, a.pollOptions())
	if err != nil {
		return "", fmt.Errorf("waiting for VNet creation: %w", err)
	}

	// The length check alone is not enough: Subnets[0].ID is itself a pointer
	// and dereferencing it unguarded panics on a partial response.
	if vnetResp.Properties != nil && len(vnetResp.Properties.Subnets) > 0 {
		if id := vnetResp.Properties.Subnets[0].ID; id != nil && *id != "" {
			return *id, nil
		}
	}

	return "", fmt.Errorf("subnet not found in VNet response")
}

// createPublicIP creates a static public IP address.
func (a *azureProvider) createPublicIP(ctx context.Context, subID string, cred azcore.TokenCredential, rgName, location string) (armnetwork.PublicIPAddressesClientCreateOrUpdateResponse, error) {
	a.log.Info("creating public IP", "name", "codebox", "resource_group", rgName)

	pipClient, err := armnetwork.NewPublicIPAddressesClient(subID, cred, a.clientOptions)
	if err != nil {
		return armnetwork.PublicIPAddressesClientCreateOrUpdateResponse{}, fmt.Errorf("creating public IP client: %w", err)
	}

	pipPoller, err := pipClient.BeginCreateOrUpdate(ctx, rgName, "codebox", armnetwork.PublicIPAddress{
		Location: to.Ptr(location),
		SKU: &armnetwork.PublicIPAddressSKU{
			Name: to.Ptr(armnetwork.PublicIPAddressSKUNameStandard),
		},
		Properties: &armnetwork.PublicIPAddressPropertiesFormat{
			PublicIPAllocationMethod: to.Ptr(armnetwork.IPAllocationMethodStatic),
		},
	}, nil)
	if err != nil {
		return armnetwork.PublicIPAddressesClientCreateOrUpdateResponse{}, fmt.Errorf("creating public IP: %w", err)
	}

	resp, err := pipPoller.PollUntilDone(ctx, a.pollOptions())
	if err != nil {
		return armnetwork.PublicIPAddressesClientCreateOrUpdateResponse{}, fmt.Errorf("waiting for public IP creation: %w", err)
	}

	return resp, nil
}

// createNIC creates a network interface attached to the given subnet, public IP, and NSG.
func (a *azureProvider) createNIC(
	ctx context.Context, subID string, cred azcore.TokenCredential,
	rgName, location string, nsgID *string, subnetID string, pipID *string,
) (armnetwork.InterfacesClientCreateOrUpdateResponse, error) {
	a.log.Info("creating NIC", "name", nicName, "resource_group", rgName)

	nicClient, err := armnetwork.NewInterfacesClient(subID, cred, a.clientOptions)
	if err != nil {
		return armnetwork.InterfacesClientCreateOrUpdateResponse{}, fmt.Errorf("creating NIC client: %w", err)
	}

	nicPoller, err := nicClient.BeginCreateOrUpdate(ctx, rgName, nicName, armnetwork.Interface{
		Location: to.Ptr(location),
		Properties: &armnetwork.InterfacePropertiesFormat{
			NetworkSecurityGroup: &armnetwork.SecurityGroup{ID: nsgID},
			IPConfigurations: []*armnetwork.InterfaceIPConfiguration{
				{
					Name: to.Ptr("ipconfig1"),
					Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
						Subnet:                    &armnetwork.Subnet{ID: to.Ptr(subnetID)},
						PublicIPAddress:           &armnetwork.PublicIPAddress{ID: pipID},
						PrivateIPAllocationMethod: to.Ptr(armnetwork.IPAllocationMethodDynamic),
					},
				},
			},
		},
	}, nil)
	if err != nil {
		return armnetwork.InterfacesClientCreateOrUpdateResponse{}, fmt.Errorf("creating NIC: %w", err)
	}

	resp, err := nicPoller.PollUntilDone(ctx, a.pollOptions())
	if err != nil {
		return armnetwork.InterfacesClientCreateOrUpdateResponse{}, fmt.Errorf("waiting for NIC creation: %w", err)
	}

	return resp, nil
}

// createVM creates the virtual machine with the given configuration.
//
// The VM's name is recorded in st as soon as Azure accepts the request, before
// waiting for provisioning, which takes minutes. An interrupt during that wait
// then resumes the VM on the next 'up' rather than trying to create it again.
func (a *azureProvider) createVM(
	ctx context.Context, subID string, cred azcore.TokenCredential, st *state.Box,
	rgName, location, vmSize, pubKey, userData string, nicID *string,
) error {
	a.log.Info("creating VM", "name", boxVMName, "resource_group", rgName, "vm_size", vmSize)

	vmClient, err := armcompute.NewVirtualMachinesClient(subID, cred, a.clientOptions)
	if err != nil {
		return fmt.Errorf("creating VM client: %w", err)
	}

	vmPoller, err := vmClient.BeginCreateOrUpdate(ctx, rgName, boxVMName, armcompute.VirtualMachine{
		Location: to.Ptr(location),
		Properties: &armcompute.VirtualMachineProperties{
			HardwareProfile: &armcompute.HardwareProfile{
				VMSize: to.Ptr(armcompute.VirtualMachineSizeTypes(vmSize)),
			},
			DiagnosticsProfile: &armcompute.DiagnosticsProfile{
				BootDiagnostics: &armcompute.BootDiagnostics{
					Enabled: to.Ptr(true),
				},
			},
			StorageProfile: &armcompute.StorageProfile{
				ImageReference: &armcompute.ImageReference{
					CommunityGalleryImageID: to.Ptr("/CommunityGalleries/Fedora-5e266ba4-2250-406d-adad-5d73860d958f/Images/Fedora-Cloud-43-x64/Versions/latest"),
				},
				OSDisk: &armcompute.OSDisk{
					CreateOption: to.Ptr(armcompute.DiskCreateOptionTypesFromImage),
					// Azure deletes the disk with the VM, so an interrupted
					// DestroyVM cannot leave an orphaned disk still billed.
					DeleteOption: to.Ptr(armcompute.DiskDeleteOptionTypesDelete),
					ManagedDisk: &armcompute.ManagedDiskParameters{
						StorageAccountType: to.Ptr(armcompute.StorageAccountTypesStandardSSDLRS),
					},
				},
			},
			OSProfile: &armcompute.OSProfile{
				ComputerName:  to.Ptr("codebox"),
				AdminUsername: to.Ptr(state.DefaultUser),
				LinuxConfiguration: &armcompute.LinuxConfiguration{
					DisablePasswordAuthentication: to.Ptr(true),
					SSH: &armcompute.SSHConfiguration{
						PublicKeys: []*armcompute.SSHPublicKey{
							{
								Path:    to.Ptr(fmt.Sprintf("/home/%s/.ssh/authorized_keys", state.DefaultUser)),
								KeyData: to.Ptr(pubKey),
							},
						},
					},
				},
			},
			NetworkProfile: &armcompute.NetworkProfile{
				NetworkInterfaces: []*armcompute.NetworkInterfaceReference{
					{
						ID: nicID,
						Properties: &armcompute.NetworkInterfaceReferenceProperties{
							Primary: to.Ptr(true),
						},
					},
				},
			},
			UserData: to.Ptr(userData),
		},
	}, nil)
	if err != nil {
		return fmt.Errorf("creating VM: %w", err)
	}

	st.ProviderData[KeyVMName] = boxVMName

	if _, err := vmPoller.PollUntilDone(ctx, a.pollOptions()); err != nil {
		return fmt.Errorf("waiting for VM creation: %w", err)
	}

	return nil
}

// createKeyVaultAndStoreKey creates a Key Vault and stores the SSH private key
// as a secret. Returns the Key Vault name.
func (a *azureProvider) createKeyVaultAndStoreKey(
	ctx context.Context, subID string, cred azcore.TokenCredential,
	identity *identityInfo, rgName, location, sshPrivKey string,
) (string, error) {
	rgID := resourceGroupID(subID, rgName)
	kvName := keyVaultName(rgID)
	a.log.Info("creating Key Vault", "name", kvName, "resource_group", rgName)

	if err := a.ensureKeyVaultPurged(ctx, subID, cred, kvName, location, rgID); err != nil {
		return "", fmt.Errorf("purging stale Key Vault: %w", err)
	}

	kvClient, err := armkeyvault.NewVaultsClient(subID, cred, a.clientOptions)
	if err != nil {
		return "", fmt.Errorf("creating Key Vault client: %w", err)
	}

	kvPoller, err := kvClient.BeginCreateOrUpdate(ctx, rgName, kvName, armkeyvault.VaultCreateOrUpdateParameters{
		Location: to.Ptr(location),
		Properties: &armkeyvault.VaultProperties{
			TenantID: to.Ptr(identity.TenantID),
			SKU: &armkeyvault.SKU{
				Family: to.Ptr(armkeyvault.SKUFamilyA),
				Name:   to.Ptr(armkeyvault.SKUNameStandard),
			},
			AccessPolicies: []*armkeyvault.AccessPolicyEntry{
				{
					TenantID: to.Ptr(identity.TenantID),
					ObjectID: to.Ptr(identity.ObjectID),
					Permissions: &armkeyvault.Permissions{
						Secrets: []*armkeyvault.SecretPermissions{
							to.Ptr(armkeyvault.SecretPermissionsGet),
							to.Ptr(armkeyvault.SecretPermissionsSet),
							to.Ptr(armkeyvault.SecretPermissionsDelete),
						},
					},
				},
			},
		},
	}, nil)
	if err != nil {
		return "", fmt.Errorf("creating Key Vault: %w", err)
	}

	if _, err := kvPoller.PollUntilDone(ctx, a.pollOptions()); err != nil {
		return "", fmt.Errorf("waiting for Key Vault creation: %w", err)
	}

	if sshPrivKey != "" {
		a.log.Info("storing SSH private key in Key Vault", "vault", kvName)
		kvURL := keyVaultURL(kvName)

		secretClient, err := azsecrets.NewClient(kvURL, cred, a.secretsOptions)
		if err != nil {
			return "", fmt.Errorf("creating Key Vault secrets client: %w", err)
		}

		_, err = secretClient.SetSecret(ctx, sshPrivateKeySecretName, azsecrets.SetSecretParameters{
			Value: to.Ptr(sshPrivKey),
		}, nil)
		if err != nil {
			return "", fmt.Errorf("storing SSH private key in Key Vault: %w", err)
		}
	}

	return kvName, nil
}

func (a *azureProvider) Down(ctx context.Context, req provider.Request) error {
	st := req.Box

	subID, cred, err := a.authFor(req)
	if err != nil {
		return err
	}

	rg, err := requireProviderData(st, KeyResourceGroup, "resource group")
	if err != nil {
		return err
	}

	vmName, err := requireProviderData(st, KeyVMName, "VM name")
	if err != nil {
		return err
	}

	a.log.Info("deallocating VM", "resource_group", rg, "vm_name", vmName)

	vmClient, err := armcompute.NewVirtualMachinesClient(subID, cred, a.clientOptions)
	if err != nil {
		return fmt.Errorf("creating VM client: %w", err)
	}

	poller, err := vmClient.BeginDeallocate(ctx, rg, vmName, nil)
	if err != nil {
		if isNotFound(err) {
			a.log.Info("VM already gone, skipping deallocation", "resource_group", rg, "vm_name", vmName)
			st.SetDown()

			return nil
		}

		return fmt.Errorf("deallocating VM: %w", err)
	}

	if _, err := poller.PollUntilDone(ctx, a.pollOptions()); err != nil {
		if isNotFound(err) {
			a.log.Info("VM disappeared during deallocation", "resource_group", rg, "vm_name", vmName)
			st.SetDown()

			return nil
		}

		return fmt.Errorf("waiting for VM deallocation: %w", err)
	}

	st.SetDown()

	return nil
}

func (a *azureProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	st := req.Box

	subID, cred, err := a.authFor(req)
	if err != nil {
		return err
	}

	rg, err := requireProviderData(st, KeyResourceGroup, "resource group")
	if err != nil {
		return err
	}

	vmName, err := requireProviderData(st, KeyVMName, "VM name")
	if err != nil {
		return err
	}

	vmClient, err := armcompute.NewVirtualMachinesClient(subID, cred, a.clientOptions)
	if err != nil {
		return fmt.Errorf("creating VM client: %w", err)
	}

	// Fetch the VM to find the OS disk name before deleting it.
	var osDiskName string

	vmResp, err := vmClient.Get(ctx, rg, vmName, nil)
	if err != nil {
		if isNotFound(err) {
			a.log.Info("VM already gone, skipping deletion", "resource_group", rg, "vm_name", vmName)
			return nil
		}

		return fmt.Errorf("getting VM: %w", err)
	}

	if vmResp.Properties != nil && vmResp.Properties.StorageProfile != nil &&
		vmResp.Properties.StorageProfile.OSDisk != nil && vmResp.Properties.StorageProfile.OSDisk.Name != nil {
		osDiskName = *vmResp.Properties.StorageProfile.OSDisk.Name
	}

	// Delete the VM.
	a.log.Info("deleting VM", "resource_group", rg, "vm_name", vmName)

	vmPoller, err := vmClient.BeginDelete(ctx, rg, vmName, nil)
	if err != nil {
		if isNotFound(err) {
			a.log.Info("VM disappeared before deletion", "resource_group", rg, "vm_name", vmName)
			return nil
		}

		return fmt.Errorf("deleting VM: %w", err)
	}

	if _, err := vmPoller.PollUntilDone(ctx, a.pollOptions()); err != nil {
		return fmt.Errorf("waiting for VM deletion: %w", err)
	}

	a.log.Info("VM deleted", "resource_group", rg, "vm_name", vmName)

	// Delete the OS disk explicitly: a VM created without
	// DeleteOption=Delete keeps it when the VM is deleted.
	if osDiskName != "" {
		a.log.Info("deleting OS disk", "resource_group", rg, "disk_name", osDiskName)

		diskClient, err := armcompute.NewDisksClient(subID, cred, a.clientOptions)
		if err != nil {
			return fmt.Errorf("creating disks client: %w", err)
		}

		diskPoller, err := diskClient.BeginDelete(ctx, rg, osDiskName, nil)
		if err != nil {
			if isNotFound(err) {
				a.log.Info("OS disk already gone", "resource_group", rg, "disk_name", osDiskName)
				return nil
			}

			return fmt.Errorf("deleting OS disk: %w", err)
		}

		if _, err := diskPoller.PollUntilDone(ctx, a.pollOptions()); err != nil {
			return fmt.Errorf("waiting for OS disk deletion: %w", err)
		}

		a.log.Info("OS disk deleted", "resource_group", rg, "disk_name", osDiskName)
	}

	return nil
}

func (a *azureProvider) Delete(ctx context.Context, req provider.Request) error {
	st := req.Box

	subID, cred, err := a.authFor(req)
	if err != nil {
		return err
	}

	rgClient, err := armresources.NewResourceGroupsClient(subID, cred, a.clientOptions)
	if err != nil {
		return fmt.Errorf("creating resource groups client: %w", err)
	}

	rg := st.ProviderData[KeyResourceGroup]
	if rg == "" {
		// The group's name was never saved, which happens when the process
		// is killed outright during creation. Fall back to the name codebox
		// would have used, but only delete it if it is provably ours.
		rg, err = a.unrecordedResourceGroup(ctx, rgClient, cred, req)
		if err != nil || rg == "" {
			return err
		}
	}

	a.log.Info("deleting resource group", "name", rg)

	poller, err := rgClient.BeginDelete(ctx, rg, nil)
	if err != nil {
		if isNotFound(err) {
			a.log.Info("resource group already gone, skipping deletion", "name", rg)
			return nil
		}

		return fmt.Errorf("deleting resource group: %w", err)
	}

	if _, err := poller.PollUntilDone(ctx, a.pollOptions()); err != nil {
		if isNotFound(err) {
			a.log.Info("resource group disappeared during deletion", "name", rg)
			return nil
		}

		return fmt.Errorf("waiting for resource group deletion: %w", err)
	}

	a.log.Info("resource group deleted", "name", rg)

	return nil
}

// unrecordedResourceGroup returns the conventional resource group name for a
// box whose state does not record one, or "" if the box has no such group.
//
// A group is only returned if its tags mark it as the group codebox created
// for this box: owned by the caller and carrying the box's key. The name
// alone is not enough -- another machine may own a box of the same name --
// and deleting a group deletes everything in it.
//
// A group that is not the box's is left alone, and is no reason to fail:
// the group's name is recorded before anything is created in it, so a box
// that recorded none -- one whose create was refused because the group was
// another box's, say -- has nothing in the cloud to delete. Only without the
// box's key, when ownership cannot be told, is that an error.
func (a *azureProvider) unrecordedResourceGroup(
	ctx context.Context, rgClient *armresources.ResourceGroupsClient, cred azcore.TokenCredential, req provider.Request,
) (string, error) {
	st := req.Box
	rg := rgPrefix + st.Name

	resp, err := rgClient.Get(ctx, rg, nil)
	if err != nil {
		if isNotFound(err) {
			a.log.Info("box has no resource group recorded and none exists", "name", st.Name)
			return "", nil
		}

		return "", fmt.Errorf("looking up resource group %s: %w", rg, err)
	}

	keyID, err := provider.KeyID(req.SSHPublicKey)
	if err != nil {
		return "", fmt.Errorf(
			"box %q has no resource group recorded, and without its public key codebox cannot tell whether "+
				"%s is this box's; refusing to delete it. If the box never created any Azure resources, "+
				"remove its local state with 'codebox rm --forget'", st.Name, rg)
	}

	identity, err := identityFromCredential(ctx, cred)
	if err != nil {
		return "", fmt.Errorf("resolving Azure identity: %w", err)
	}

	if tagValue(resp.Tags, tagUserID) != identity.ObjectID || !taggedWithKey(resp.Tags, keyID) {
		a.log.Warn("leaving a resource group that was not created for this box", "name", st.Name, "resource_group", rg)

		return "", nil
	}

	return rg, nil
}

func (a *azureProvider) Status(ctx context.Context, req provider.Request) error {
	st := req.Box

	subID, cred, err := a.authFor(req)
	if err != nil {
		return err
	}

	rg, err := requireProviderData(st, KeyResourceGroup, "resource group")
	if err != nil {
		return err
	}

	vmName, err := requireProviderData(st, KeyVMName, "VM name")
	if err != nil {
		return err
	}

	vmClient, err := armcompute.NewVirtualMachinesClient(subID, cred, a.clientOptions)
	if err != nil {
		return fmt.Errorf("creating VM client: %w", err)
	}

	resp, err := vmClient.InstanceView(ctx, rg, vmName, nil)
	if err != nil {
		return fmt.Errorf("getting VM instance view: %w", err)
	}

	powerState := extractPowerState(resp.Statuses)
	switch powerState {
	case "running":
		st.Status = state.StatusUp
	case "deallocated":
		st.Status = state.StatusDown
	case "stopped":
		st.Status = state.StatusDown

		a.log.Warn("VM is stopped but still allocated, so it is still billed; "+
			"'codebox down' deallocates it", "name", st.Name)
	default:
		st.Status = state.StatusUnknown
	}

	if st.Status == state.StatusUp {
		ip, err := a.fetchPublicIP(ctx, subID, cred, rg)
		if err != nil {
			return fmt.Errorf("fetching public IP: %w", err)
		}

		st.IP = ip
	}

	st.UpdatedAt = time.Now()

	return nil
}

// fetchPublicIP retrieves the current IP address of the "codebox" public IP
// resource in the given resource group.
func (a *azureProvider) fetchPublicIP(ctx context.Context, subID string, cred azcore.TokenCredential, rg string) (string, error) {
	pipClient, err := armnetwork.NewPublicIPAddressesClient(subID, cred, a.clientOptions)
	if err != nil {
		return "", fmt.Errorf("creating public IP client: %w", err)
	}

	pipResp, err := pipClient.Get(ctx, rg, "codebox", nil)
	if err != nil {
		return "", fmt.Errorf("getting public IP: %w", err)
	}

	if pipResp.Properties == nil || pipResp.Properties.IPAddress == nil {
		return "", fmt.Errorf("public IP address not yet assigned")
	}

	return *pipResp.Properties.IPAddress, nil
}

// ensureKeyVaultPurged checks if there is a soft-deleted Key Vault with the
// given name and purges it so a new vault can be created with the same name.
//
// Purging is irreversible and Key Vault names are globally unique across all
// of Azure, so the soft-deleted vault is first confirmed to have belonged to
// wantRGID. Without that check a hash collision would make codebox attempt to
// permanently destroy an unrelated tenant's vault.
func (a *azureProvider) ensureKeyVaultPurged(
	ctx context.Context, subID string, cred azcore.TokenCredential, kvName, location, wantRGID string,
) error {
	kvClient, err := armkeyvault.NewVaultsClient(subID, cred, a.clientOptions)
	if err != nil {
		return fmt.Errorf("creating Key Vault client: %w", err)
	}

	// Check if a soft-deleted vault with this name exists.
	deleted, err := kvClient.GetDeleted(ctx, kvName, location, nil)
	if err != nil {
		if isNotFound(err) {
			return nil
		}

		// Any other error is unexpected and should be surfaced.
		return fmt.Errorf("checking for soft-deleted Key Vault: %w", err)
	}

	if err := verifyVaultOwnership(deleted.Properties, kvName, wantRGID); err != nil {
		return err
	}

	a.log.Info("purging soft-deleted Key Vault", "name", kvName)

	poller, err := kvClient.BeginPurgeDeleted(ctx, kvName, location, nil)
	if err != nil {
		return fmt.Errorf("purging Key Vault: %w", err)
	}

	if _, err := poller.PollUntilDone(ctx, a.pollOptions()); err != nil {
		return fmt.Errorf("waiting for Key Vault purge: %w", err)
	}

	return nil
}

// verifyVaultOwnership reports whether a soft-deleted vault originally lived in
// the expected resource group. It refuses to confirm ownership when the
// originating resource ID is unavailable, so an ambiguous response never
// results in a purge.
func verifyVaultOwnership(props *armkeyvault.DeletedVaultProperties, kvName, wantRGID string) error {
	if props == nil || props.VaultID == nil {
		return fmt.Errorf(
			"refusing to purge soft-deleted Key Vault %q: Azure did not report which resource group it belonged to",
			kvName,
		)
	}

	// VaultID is the full ARM ID of the original vault; the resource group ID
	// is its prefix. Compare case-insensitively, as ARM IDs are not
	// case-normalised.
	if !strings.HasPrefix(strings.ToLower(*props.VaultID), strings.ToLower(wantRGID)+"/") {
		return fmt.Errorf(
			"refusing to purge soft-deleted Key Vault %q: it belongs to %q, not to %q "+
				"(this indicates a Key Vault name collision)",
			kvName, *props.VaultID, wantRGID,
		)
	}

	return nil
}
