package azure

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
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

// errVMNotFound is returned by resumeVM when the box's VM no longer exists
// in Azure (e.g. manually deleted). The caller falls through to the full
// create path.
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

// resourceName names each of a box's resources -- its VM, NIC, NSG, VNet and
// public IP -- within the box's resource group.
const resourceName = "codebox"

// fedoraImage is the community gallery image every box is created from.
const fedoraImage = "Fedora-Cloud-45-x64"

// Resource group tags codebox reads and writes. Besides these, a box's
// group carries the labels every provider marks a box's resources with (see
// provider.OwnerLabels).
const (
	tagUserID  = "codebox-user-id"
	tagNetwork = "codebox-network"
	tagProfile = "codebox-profile"

	// tagSSHAllowCIDR is the source range a public box was created to
	// admit, when one was chosen with --ssh-allow-cidr.
	tagSSHAllowCIDR = "codebox-ssh-allow-cidr"
)

// tagsOf returns a resource's tags as plain strings, as provider.OwnedBy
// reads them.
func tagsOf(tags map[string]*string) map[string]string {
	out := make(map[string]string, len(tags))

	for k, v := range tags {
		if v != nil {
			out[k] = *v
		}
	}

	return out
}

// New returns a new Azure provider that logs to log.
func New(log *slog.Logger) provider.Provider {
	return &azureProvider{log: log, newCredential: func() (azcore.TokenCredential, error) {
		return azidentity.NewDefaultAzureCredential(nil)
	}}
}

// azureProvider implements provider.Provider using the Azure SDK.
type azureProvider struct {
	log *slog.Logger

	// newCredential builds the credential used for every API call: the
	// default Azure chain, or a fake in tests.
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

// await waits for the long-running operation a Begin call started. err is
// the Begin call's error; a failure to start or to finish is described by
// what.
func await[T any](ctx context.Context, a *azureProvider, what string, poller *runtime.Poller[T], err error) (T, error) {
	var resp T

	if err == nil {
		resp, err = poller.PollUntilDone(ctx, a.pollOptions())
	}

	if err != nil {
		return resp, fmt.Errorf("%s: %w", what, err)
	}

	return resp, nil
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}

	return def
}

func (a *azureProvider) Up(ctx context.Context, req provider.Request) error {
	st := req.Box
	create := !req.UserData.IsZero()

	cfg, vmSize, location, err := createSettings(req)
	if err != nil {
		return err
	}

	b, err := a.resolve(ctx, req)
	if create && errors.Is(err, provider.ErrNothingFound) {
		// A create request is how a box none of whose resources exist is
		// created afresh: the records of what is gone are dropped, and the
		// box is looked for again as one that recorded nothing.
		a.log.Warn("none of the box's recorded resources exist; creating it afresh", "name", st.Name)
		forgetResources(st.ProviderData)

		b, err = a.resolve(ctx, req)
	}

	if err != nil {
		return err
	}

	if b.vm != nil {
		err := a.resumeVM(ctx, b, st)
		if !errors.Is(err, errVMNotFound) {
			return err
		}
	}

	// No VM -- create from scratch, which needs the full create request the
	// caller only builds when told to. Every create call is a create-or-
	// update, so the resources of the box that do exist are kept.
	if !create {
		return provider.ErrNeedsCreate
	}

	if st.ProviderData[KeyVMName] != "" {
		a.log.Info("the box's VM no longer exists; recreating it in its resource group",
			"resource_group", b.name, "vm_name", b.vmName)
	}

	if location, err = a.checkCreate(ctx, cfg, st.Name, b, vmSize, location); err != nil {
		return err
	}

	c, rgName, keyID := b.c, b.name, req.KeyID

	st.EnsureProviderData()

	// Record where the box's resources live, and save it, before creating
	// any of them. Every resource goes into this one group, so with it
	// recorded an interrupted, failed or killed create can always be
	// cleaned up by 'rm', which looks for the group in the subscription
	// recorded, not the one the flags or the environment name.
	st.ProviderData[KeySubscriptionID] = c.subID
	st.ProviderData[KeyResourceGroup] = rgName
	st.ProviderData[KeyVMSize] = vmSize

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	a.log.Info("creating resource group", "name", rgName, "location", location)

	identity, nsg, err := a.createNetworkPrereqs(ctx, b, st, location, keyID, req.AllowedSSHCIDRs)
	if err != nil {
		return err
	}

	// The location is recorded only once the group exists there, so a create
	// Azure refused -- for a region the group is not in -- does not pin the
	// box to that region and have every later attempt refused as a move.
	st.ProviderData[KeyLocation] = location

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	subnetID, err := a.createVNet(ctx, c, rgName, location)
	if err != nil {
		return err
	}

	pipID, err := a.createPublicIP(ctx, c, rgName, location)
	if err != nil {
		return err
	}

	// A nil NSG ID would silently produce a NIC with no security group, and
	// therefore a VM with no SSH firewall rule at all.
	nsgID, err := requireID(nsg.ID, "network security group")
	if err != nil {
		return err
	}

	// Associating the group with the box's network interface replaces the
	// one it goes through, which may have changed since the group's rule
	// was written.
	if _, err := a.unsharedFirewall(ctx, b, st.Name); err != nil {
		return err
	}

	nicID, err := a.createNIC(ctx, c, rgName, location, nsgID, subnetID, pipID)
	if err != nil {
		return err
	}

	// The Key Vault comes before the VM: it is the step most likely to fail
	// (name conflicts, purge refusals, permissions), and failing after the
	// VM exists would leave the most expensive resource running for a box
	// that never finished being created.
	kvName, err := a.createKeyVaultAndStoreKey(ctx, c, identity, rgName, location, req.SSHPrivateKey.Reveal())
	if err != nil {
		return err
	}

	st.ProviderData[KeyKeyVaultName] = kvName

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	userData := base64.StdEncoding.EncodeToString([]byte(req.UserData.Reveal()))
	if err := a.createVM(ctx, c, req, rgName, location, vmSize, userData, nicID); err != nil {
		return err
	}

	// Re-fetch public IP to get assigned address.
	ip, err := a.fetchPublicIP(ctx, c, rgName)
	if err != nil {
		return fmt.Errorf("fetching public IP: %w", err)
	}

	st.SetUp(ip)
	st.Image = fedoraImage
	a.log.Debug("VM created", "resource_group", rgName, "ip", st.IP)

	return nil
}

// settingsFor resolves the VM size and location for creating a box's VM.
//
// A box rebuilt inside its existing resource group -- by --recreate, or after
// its VM was deleted out of band -- must stay in the group's region: Azure
// rejects resources whose location differs from an existing group's. It should
// keep its VM size too, rather than silently revert to the default.
//
// The recorded location therefore always applies, and choosing a different
// one explicitly is an error. The recorded size applies unless a size is
// given explicitly, which is how a box is resized on --recreate.
func settingsFor(cfg *Config, st *state.Box) (vmSize, location string, err error) {
	vmSize, location = cfg.VMSize, cfg.Location

	if rec := st.ProviderData[KeyLocation]; rec != "" {
		if cfg.LocationSet && !strings.EqualFold(cfg.Location, rec) {
			return "", "", errCannotMove(st.Name, rec, cfg.Location)
		}

		location = rec
	}

	if rec := st.ProviderData[KeyVMSize]; rec != "" && !cfg.VMSizeSet {
		vmSize = rec
	}

	return vmSize, location, nil
}

// createSettings resolves and checks what to create the box's VM with: the
// configuration, the subscription, and the VM's size and region. Up uses it
// before it creates anything, and CheckRebuild before 'up --recreate'
// destroys the VM.
func createSettings(req provider.Request) (cfg *Config, vmSize, location string, err error) {
	if cfg, err = configFrom(req); err != nil {
		return nil, "", "", err
	}

	if _, err := resolveSubscriptionID(cfg, req.Box); err != nil {
		return nil, "", "", err
	}

	if vmSize, location, err = settingsFor(cfg, req.Box); err != nil {
		return nil, "", "", err
	}

	for _, f := range []struct{ flag, value string }{{"--azure-vm-size", vmSize}, {"--azure-location", location}} {
		if f.value == "" {
			return nil, "", "", fmt.Errorf("%s must not be empty", f.flag)
		}
	}

	return cfg, vmSize, location, nil
}

// CheckRebuild implements provider.Provider. It returns the error Up would
// return for rebuilding the box's VM with req's settings -- a config of the
// wrong type, another subscription, another region, an empty size, a size
// the subscription cannot have in the box's region, a shared security group
// -- reading what it needs from Azure, and changing nothing there or in
// req.Box.
func (a *azureProvider) CheckRebuild(ctx context.Context, req provider.Request) error {
	cfg, vmSize, location, err := createSettings(req)
	if err != nil {
		return err
	}

	box := *req.Box
	box.ProviderData = maps.Clone(req.Box.ProviderData)
	req.Box = &box

	b, err := a.resolve(ctx, req)
	if errors.Is(err, provider.ErrNothingFound) {
		// The box is created afresh, as Up creates it.
		forgetResources(box.ProviderData)

		b, err = a.resolve(ctx, req)
	}

	if err != nil {
		return err
	}

	_, err = a.checkCreate(ctx, cfg, box.Name, b, vmSize, location)

	return err
}

// checkCreate checks what creating the box's VM in b, the box's resource
// group as resolve found it, needs before anything is created, and returns
// the region to create it in: that the group is the box's, that the box is
// not moved to another region, that the subscription can have a VM of size
// vmSize there, and that the box's security group is not shared. Up calls it
// before it creates anything, and CheckRebuild before 'up --recreate'
// destroys the VM.
func (a *azureProvider) checkCreate(
	ctx context.Context, cfg *Config, name string, b *boxGroup, vmSize, location string,
) (string, error) {
	// The group's name comes from the box's name alone, so another
	// machine's box of the same name may have it. Creating into it would
	// overwrite that box's tags, firewall rule and escrowed key, and record
	// its group as this box's, so that 'codebox rm' here would delete it.
	if b.foreign {
		return "", fmt.Errorf("resource group %s already exists and was not created for this box; it may belong "+
			"to a box named %q on another machine. Adopt that box with 'codebox sync --provider azure', "+
			"or choose another name", b.name, name)
	}

	// An existing group's region is the one its resources must use.
	if b.group != nil && b.group.Location != nil && !strings.EqualFold(*b.group.Location, location) {
		if cfg.LocationSet {
			return "", errCannotMove(name, *b.group.Location, cfg.Location)
		}

		location = *b.group.Location
	}

	if err := checkVMSize(ctx, b.c, vmSize, location); err != nil {
		return "", err
	}

	// Creating the VM writes codebox's rule in the box's security group, and
	// attaches the group to the box's network interface.
	if b.group != nil {
		if _, err := a.unsharedFirewall(ctx, b, name); err != nil {
			return "", err
		}
	}

	return location, nil
}

// errCannotMove refuses to create a box's resources in a region other than
// the one it lives in.
func errCannotMove(name, region, requested string) error {
	return fmt.Errorf("box %q lives in %s and cannot be moved to %s; delete it with 'codebox rm' and create it again "+
		"to change region", name, region, requested)
}

// requireID returns the ID Azure returned for a resource it reported as
// created. The ARM SDK models every field as a pointer, so a partial response
// would otherwise surface as a nil-pointer panic deep in a later call.
func requireID(id *string, resource string) (string, error) {
	if id == nil || *id == "" {
		return "", fmt.Errorf("the %s was reported as created but Azure returned no resource ID", resource)
	}

	return *id, nil
}

// vmIDOf is the identity of a VM as state.Box records it: the unique ID
// Azure gives it when it is created, which a VM created again under the same
// name does not share.
func vmIDOf(vm *armcompute.VirtualMachine) string {
	if vm == nil || vm.Properties == nil || vm.Properties.VMID == nil {
		return ""
	}

	return *vm.Properties.VMID
}

// resumeVM brings the box's VM to a running state. It returns errVMNotFound
// if the VM is gone by the time it is started.
func (a *azureProvider) resumeVM(ctx context.Context, b *boxGroup, st *state.Box) error {
	c, rg, vmName := b.c, b.name, b.vmName

	st.VMID = vmIDOf(b.vm)

	a.log.Debug("resuming the box's VM", "resource_group", rg, "vm_name", vmName)

	powerState, err := a.waitForStablePowerState(ctx, c, rg, vmName)
	if err != nil {
		return err
	}

	// "stopped" is as stable as "deallocated": it is what a guest
	// 'poweroff' or 'az vm stop' leaves behind, and the VM is still
	// allocated and billed. Either way, the VM is started.
	if powerState != "running" {
		a.log.Info("starting VM", "name", st.Name, "power_state", powerState)

		poller, err := c.vms.BeginStart(ctx, rg, vmName, nil)
		if _, err := await(ctx, a, "starting VM", poller, err); err != nil {
			return err
		}
	}

	ip, err := a.fetchPublicIP(ctx, c, rg)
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

// statusOf returns the box status a VM power state means.
func statusOf(powerState string) string {
	switch powerState {
	case "running":
		return state.StatusUp
	case "deallocated", "stopped":
		return state.StatusDown
	default:
		return state.StatusUnknown
	}
}

// provisioningFailure returns an error if a VM's instance view reports that
// it was never provisioned.
//
// A VM whose create Azure accepted but could not complete -- an allocation
// failure, say -- has no power state, which reads as "unknown", a state a VM
// still being provisioned also reports. Waiting for it to settle would cost
// the full timeout on every 'up' and then hide the cause.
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

// waitForStablePowerState returns a VM's power state once it is stable:
// running, deallocated or stopped.
//
// Transient states settle on their own, so an 'up' issued shortly after a
// 'down' waits rather than fails. "unknown" is what a VM still being
// provisioned reports -- the case after an interrupted create.
func (a *azureProvider) waitForStablePowerState(
	ctx context.Context, c *clients, rg, vmName string,
) (string, error) {
	pollInterval := orDefault(a.timing.powerPoll, 5*time.Second)
	maxWait := orDefault(a.timing.powerDeadline, 5*time.Minute)

	deadline := time.Now().Add(maxWait)

	var waitingOn string

	for {
		resp, err := c.vms.InstanceView(ctx, rg, vmName, nil)
		if err != nil {
			if isNotFound(err) {
				return "", errVMNotFound
			}

			return "", fmt.Errorf("getting VM instance view: %w", err)
		}

		if err := provisioningFailure(vmName, resp.Statuses); err != nil {
			return "", err
		}

		powerState := extractPowerState(resp.Statuses)

		switch powerState {
		case "running", "deallocated", "stopped":
			return powerState, nil
		}

		if powerState != waitingOn {
			a.log.Info("waiting for VM to settle", "vm_name", vmName, "power_state", powerState)
			waitingOn = powerState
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

// tagValue returns the string value of an Azure resource tag, or "" if the tag
// is missing or nil.
func tagValue(tags map[string]*string, key string) string {
	if v, ok := tags[key]; ok && v != nil {
		return *v
	}

	return ""
}

// createNetworkPrereqs creates the resource group b names, resolves the user
// identity, and creates the NSG. It returns the identity info and the NSG.
func (a *azureProvider) createNetworkPrereqs(
	ctx context.Context, b *boxGroup, st *state.Box, location, keyID string, allowedSSH []string,
) (*identityInfo, *armnetwork.SecurityGroup, error) {
	c, rgName := b.c, b.name

	identity, err := identityFromCredential(ctx, c.cred)
	if err != nil {
		return nil, nil, fmt.Errorf("resolving Azure identity: %w", err)
	}

	// The tags are what 'codebox sync' rebuilds a box's local state from on
	// another machine, so everything needed to reach the box is recorded:
	// without the network mode, an adopted tailnet box would be dialled on
	// its public IP, which its firewall denies.
	tags := map[string]*string{
		tagUserID:  to.Ptr(identity.ObjectID),
		tagNetwork: to.Ptr(st.Network),
	}

	for k, v := range provider.OwnerLabels(st.Name, keyID) {
		tags[k] = to.Ptr(v)
	}

	if st.Profile != "" {
		tags[tagProfile] = to.Ptr(st.Profile)
	}

	// A rebuilt public box admits the range it was created for again, so an
	// adopted box needs it, or a rebuild there would admit that machine's
	// address instead.
	if st.SSHAllowCIDR != "" {
		tags[tagSSHAllowCIDR] = to.Ptr(st.SSHAllowCIDR)
	}

	_, err = c.groups.CreateOrUpdate(ctx, rgName, armresources.ResourceGroup{
		Location: to.Ptr(location),
		Tags:     tags,
	}, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("creating resource group: %w", err)
	}

	// The NSG permits inbound SSH only from allowedSSH, which is empty by
	// default: boxes are reached over Tailscale.
	a.log.Info("creating NSG", "name", resourceName, "resource_group", rgName, "allowed_ssh", allowedSSH)

	// When the VM is rebuilt inside an existing group, the NSG already
	// exists, perhaps with rules an operator added. Keep those, and reset
	// only codebox's own SSH rule to what this box's network mode calls for
	// -- unless the NSG is shared, when the rule would admit that range to
	// whatever else it protects.
	existing, err := a.unsharedFirewall(ctx, b, st.Name)
	if err != nil {
		return nil, nil, err
	}

	nsg, err := a.writeSSHRules(ctx, c, rgName, to.Ptr(location), existing, allowedSSH)
	if err != nil {
		return nil, nil, err
	}

	return identity, nsg, nil
}

// createVNet creates a virtual network with a default subnet and returns the subnet ID.
func (a *azureProvider) createVNet(ctx context.Context, c *clients, rgName, location string) (string, error) {
	a.log.Info("creating VNet", "name", resourceName, "resource_group", rgName)

	vnetPoller, err := c.vnets.BeginCreateOrUpdate(ctx, rgName, resourceName, armnetwork.VirtualNetwork{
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

	vnetResp, err := await(ctx, a, "creating VNet", vnetPoller, err)
	if err != nil {
		return "", err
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

// createPublicIP creates a static public IP address and returns its ID.
func (a *azureProvider) createPublicIP(ctx context.Context, c *clients, rgName, location string) (string, error) {
	a.log.Info("creating public IP", "name", resourceName, "resource_group", rgName)

	pipPoller, err := c.pips.BeginCreateOrUpdate(ctx, rgName, resourceName, armnetwork.PublicIPAddress{
		Location: to.Ptr(location),
		SKU: &armnetwork.PublicIPAddressSKU{
			Name: to.Ptr(armnetwork.PublicIPAddressSKUNameStandard),
		},
		Properties: &armnetwork.PublicIPAddressPropertiesFormat{
			PublicIPAllocationMethod: to.Ptr(armnetwork.IPAllocationMethodStatic),
		},
	}, nil)

	resp, err := await(ctx, a, "creating public IP", pipPoller, err)
	if err != nil {
		return "", err
	}

	return requireID(resp.ID, "public IP")
}

// createNIC creates a network interface attached to the given subnet, public
// IP, and NSG, and returns its ID.
func (a *azureProvider) createNIC(
	ctx context.Context, c *clients, rgName, location, nsgID, subnetID, pipID string,
) (string, error) {
	a.log.Info("creating NIC", "name", resourceName, "resource_group", rgName)

	nicPoller, err := c.nics.BeginCreateOrUpdate(ctx, rgName, resourceName, armnetwork.Interface{
		Location: to.Ptr(location),
		Properties: &armnetwork.InterfacePropertiesFormat{
			NetworkSecurityGroup: &armnetwork.SecurityGroup{ID: to.Ptr(nsgID)},
			IPConfigurations: []*armnetwork.InterfaceIPConfiguration{
				{
					Name: to.Ptr("ipconfig1"),
					Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
						Subnet:                    &armnetwork.Subnet{ID: to.Ptr(subnetID)},
						PublicIPAddress:           &armnetwork.PublicIPAddress{ID: to.Ptr(pipID)},
						PrivateIPAllocationMethod: to.Ptr(armnetwork.IPAllocationMethodDynamic),
					},
				},
			},
		},
	}, nil)

	resp, err := await(ctx, a, "creating NIC", nicPoller, err)
	if err != nil {
		return "", err
	}

	return requireID(resp.ID, "network interface")
}

// createVM creates the virtual machine with the given configuration.
//
// The VM's name is recorded in req's box, and saved, as soon as Azure accepts
// the request, before waiting for provisioning, which takes minutes. An
// interrupt during that wait then resumes the VM on the next 'up' rather
// than trying to create it again.
func (a *azureProvider) createVM(
	ctx context.Context, c *clients, req provider.Request, rgName, location, vmSize, userData, nicID string,
) error {
	st, pubKey := req.Box, req.SSHPublicKey

	a.log.Info("creating VM", "name", resourceName, "resource_group", rgName, "vm_size", vmSize)

	vmPoller, err := c.vms.BeginCreateOrUpdate(ctx, rgName, resourceName, armcompute.VirtualMachine{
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
					CommunityGalleryImageID: to.Ptr("/CommunityGalleries/Fedora-5e266ba4-2250-406d-adad-5d73860d958f/Images/" + fedoraImage + "/Versions/latest"),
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
						ID: to.Ptr(nicID),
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

	st.ProviderData[KeyVMName] = resourceName

	if err := req.SaveCheckpoint(); err != nil {
		return err
	}

	resp, err := vmPoller.PollUntilDone(ctx, a.pollOptions())
	if err != nil {
		return fmt.Errorf("waiting for VM creation: %w", err)
	}

	st.VMID = vmIDOf(&resp.VirtualMachine)

	return nil
}

// createKeyVaultAndStoreKey creates a Key Vault and stores the SSH private key
// as a secret. Returns the Key Vault name.
func (a *azureProvider) createKeyVaultAndStoreKey(
	ctx context.Context, c *clients,
	identity *identityInfo, rgName, location, sshPrivKey string,
) (string, error) {
	rgID := resourceGroupID(c.subID, rgName)
	kvName := keyVaultName(rgID)
	a.log.Info("creating Key Vault", "name", kvName, "resource_group", rgName)

	if err := a.ensureKeyVaultPurged(ctx, c, kvName, location, rgID); err != nil {
		return "", fmt.Errorf("purging stale Key Vault: %w", err)
	}

	kvPoller, err := c.vaults.BeginCreateOrUpdate(ctx, rgName, kvName, armkeyvault.VaultCreateOrUpdateParameters{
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
	if _, err := await(ctx, a, "creating Key Vault", kvPoller, err); err != nil {
		return "", err
	}

	if sshPrivKey != "" {
		a.log.Info("storing SSH private key in Key Vault", "vault", kvName)
		kvURL := keyVaultURL(kvName)

		secretClient, err := azsecrets.NewClient(kvURL, c.cred, a.secretsOptions)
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
	b, err := a.resolve(ctx, req)
	if err != nil {
		return err
	}

	if b.vm != nil {
		a.log.Info("deallocating VM", "resource_group", b.name, "vm_name", b.vmName)

		poller, err := b.c.vms.BeginDeallocate(ctx, b.name, b.vmName, nil)
		if _, err := await(ctx, a, "deallocating VM", poller, err); err != nil && !isNotFound(err) {
			return err
		}
	} else {
		a.log.Info("the box has no VM, so there is nothing to stop", "name", req.Box.Name)
	}

	req.Box.SetDown()

	return nil
}

func (a *azureProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	b, err := a.resolve(ctx, req)
	if err != nil {
		return err
	}

	c, rg, vmName := b.c, b.name, b.vmName

	if b.vm == nil {
		a.log.Info("the box has no VM to delete", "name", req.Box.Name)
		req.Box.VMID = ""

		return nil
	}

	var osDiskName string

	if p := b.vm.Properties; p != nil && p.StorageProfile != nil && p.StorageProfile.OSDisk != nil &&
		p.StorageProfile.OSDisk.Name != nil {
		osDiskName = *p.StorageProfile.OSDisk.Name
	}

	// Delete the VM.
	a.log.Info("deleting VM", "resource_group", rg, "vm_name", vmName)

	vmPoller, err := c.vms.BeginDelete(ctx, rg, vmName, nil)
	if isNotFound(err) {
		a.log.Info("VM disappeared before deletion", "resource_group", rg, "vm_name", vmName)

		req.Box.VMID = ""

		return nil
	}

	if _, err := await(ctx, a, "deleting VM", vmPoller, err); err != nil {
		return err
	}

	a.log.Info("VM deleted", "resource_group", rg, "vm_name", vmName)

	req.Box.VMID = ""

	// Delete the OS disk explicitly: a VM created without
	// DeleteOption=Delete keeps it when the VM is deleted.
	if osDiskName != "" {
		a.log.Info("deleting OS disk", "resource_group", rg, "disk_name", osDiskName)

		diskPoller, err := c.disks.BeginDelete(ctx, rg, osDiskName, nil)
		if isNotFound(err) {
			a.log.Info("OS disk already gone", "resource_group", rg, "disk_name", osDiskName)
			return nil
		}

		if _, err := await(ctx, a, "deleting OS disk", diskPoller, err); err != nil {
			return err
		}

		a.log.Info("OS disk deleted", "resource_group", rg, "disk_name", osDiskName)
	}

	return nil
}

func (a *azureProvider) Delete(ctx context.Context, req provider.Request) error {
	st := req.Box

	b, err := a.resolve(ctx, req)
	if err != nil {
		return err
	}

	// A group of the box's name that is not the box's is no reason to fail:
	// the box has nothing in it.
	if b.group == nil {
		a.log.Info("the box has no resource group to delete", "name", st.Name, "resource_group", b.name)
		forgetResources(st.ProviderData)

		return nil
	}

	a.log.Info("deleting resource group", "name", b.name)

	poller, err := b.c.groups.BeginDelete(ctx, b.name, nil)
	if _, err := await(ctx, a, "deleting resource group", poller, err); err != nil && !isNotFound(err) {
		return err
	}

	a.log.Info("resource group deleted", "name", b.name)
	forgetResources(st.ProviderData)
	st.VMID = ""

	return nil
}

func (a *azureProvider) Status(ctx context.Context, req provider.Request) error {
	st := req.Box

	b, err := a.resolve(ctx, req)
	if err != nil {
		return err
	}

	if b.vm == nil {
		return fmt.Errorf("box %q has no VM: %w", st.Name, provider.ErrNeedsCreate)
	}

	st.VMID = vmIDOf(b.vm)

	powerState := "unknown"
	if p := b.vm.Properties; p != nil && p.InstanceView != nil {
		powerState = extractPowerState(p.InstanceView.Statuses)
	}

	if powerState == "stopped" {
		a.log.Warn("VM is stopped but still allocated, so it is still billed; "+
			"'codebox down' deallocates it", "name", st.Name)
	}

	st.Status = statusOf(powerState)

	if st.Status == state.StatusUp {
		ip, err := a.fetchPublicIP(ctx, b.c, b.name)
		if err != nil {
			return fmt.Errorf("fetching public IP: %w", err)
		}

		st.IP = ip
	}

	st.UpdatedAt = time.Now()

	return nil
}

// fetchPublicIP retrieves the current IP address of the box's public IP
// resource in the given resource group.
func (a *azureProvider) fetchPublicIP(ctx context.Context, c *clients, rg string) (string, error) {
	pipResp, err := c.pips.Get(ctx, rg, resourceName, nil)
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
	ctx context.Context, c *clients, kvName, location, wantRGID string,
) error {
	// Check if a soft-deleted vault with this name exists.
	deleted, err := c.vaults.GetDeleted(ctx, kvName, location, nil)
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

	poller, err := c.vaults.BeginPurgeDeleted(ctx, kvName, location, nil)
	_, err = await(ctx, a, "purging Key Vault", poller, err)

	return err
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
