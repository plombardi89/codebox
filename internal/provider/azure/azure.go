package azure

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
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
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/provider"
)

// isNotFound reports whether err is an Azure API 404 Not Found response.
func isNotFound(err error) bool {
	var respErr *azcore.ResponseError

	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound
}

// errVMNotFound is returned by resumeVM when the box's VM no longer exists
// in Azure (e.g. manually deleted). The caller takes the box as having no
// VM.
var errVMNotFound = errors.New("VM not found")

// The keys of Box.Resources: the names of the box's resource group and of
// the VM in it, the subscription they are in, the group's region, which
// every resource in it shares, and the size the box's VM is created with,
// as the tags of the box's resources record it.
const (
	KeyResourceGroup  = "resource_group"
	KeyVMName         = "vm_name"
	KeySubscriptionID = "subscription_id"
	KeyLocation       = "location"
	KeyVMSize         = "vm_size"
)

// tagVMSize is the tag that records, on a box's resource group and VM, the
// size its VM is created with. Its region is its group's.
const tagVMSize = "codebox-vm-size"

// tagPrefix begins the name of every tag codebox gives a resource, this
// release's and earlier ones'.
const tagPrefix = "codebox-"

// Name is the identifier under which this provider is registered and the
// value accepted by the --provider flag.
const Name = "azure"

// rgPrefix begins the name of each box's resource group, which goes on with
// the box's name and a random suffix.
const rgPrefix = boxname.HostPrefix

// resourceName names the box's VNet, NIC and public IP within its resource
// group, and, with a random suffix, its VM.
const resourceName = "codebox"

// groupNameAttempts is how many names a box's resource group is tried under
// before its create gives up: a name is taken only by chance, which is next
// to never.
const groupNameAttempts = 3

// osDiskSizeGB is the size of every box's OS disk, in GiB. Azure otherwise
// gives a VM a disk the size of its image, which for Fedora's is 5 GiB, most
// of which a box's setup takes.
const osDiskSizeGB = 64

// tagsOf returns a resource's tags as plain strings, as provider.OwnedBy
// reads them. Azure takes a tag's name whatever its case, so the names of
// codebox's tags are read in lower case, as codebox gives them: one recased
// in the Azure portal is the same tag.
func tagsOf(tags map[string]*string) map[string]string {
	out := make(map[string]string, len(tags))

	for k, v := range tags {
		if v == nil {
			continue
		}

		if lower := strings.ToLower(k); strings.HasPrefix(lower, tagPrefix) {
			k = lower
		}

		out[k] = *v
	}

	return out
}

// keepOthers returns labels, with those of the tags existing, a resource's,
// read by tagsOf, that are not codebox's: someone else gave the resource
// those, and an update of it keeps them.
func keepOthers(labels, existing map[string]string) map[string]string {
	out := maps.Clone(labels)

	for k, v := range existing {
		if !strings.HasPrefix(k, tagPrefix) {
			out[k] = v
		}
	}

	return out
}

// azureTags returns labels as the tags of an Azure resource.
func azureTags(labels map[string]string) map[string]*string {
	out := make(map[string]*string, len(labels))

	for k, v := range labels {
		out[k] = to.Ptr(v)
	}

	return out
}

// randomSuffix returns 12 random lowercase hex digits, which end the name of
// a box's resource group and VM, so that each is new when it is created.
func randomSuffix() (string, error) {
	b := make([]byte, 6)

	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating a resource name: %w", err)
	}

	return hex.EncodeToString(b), nil
}

// New returns a new Azure provider that logs to log.
func New(log *slog.Logger) provider.Provider {
	return &azureProvider{log: log, newCredential: func(cfg *Config) (azcore.TokenCredential, error) {
		if cfg.UseCLI {
			return azidentity.NewAzureCLICredential(&azidentity.AzureCLICredentialOptions{Subscription: cfg.SubscriptionID})
		}

		return azidentity.NewDefaultAzureCredential(nil)
	}}
}

// azureProvider implements provider.Provider using the Azure SDK.
type azureProvider struct {
	log *slog.Logger

	// newCredential builds the credential used for every API call: the
	// default Azure chain, a pinned CLI subscription, or a fake in tests.
	newCredential func(*Config) (azcore.TokenCredential, error)

	// clientOptions are passed to every SDK client. Tests set them to route
	// requests to in-memory fakes; production leaves them nil, which
	// selects the SDK defaults.
	clientOptions *arm.ClientOptions

	// timing overrides polling intervals and deadlines. The zero value
	// selects the production defaults.
	timing timing
}

// timing holds the intervals and deadlines the provider polls with.
type timing struct {
	powerPoll     time.Duration
	powerDeadline time.Duration

	// lroPoll is how often long-running operations are polled. Zero leaves
	// the SDK default, which honors the service's Retry-After.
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

// Recheck after discovery and any confirmation prompt. A group being
// deleted must not be mistaken for an interrupted create with no VM.
func (a *azureProvider) openActive(ctx context.Context, req provider.Request) (*Config, *clients, *boxResources, error) {
	cfg, c, res, err := a.open(ctx, req)
	if err != nil {
		return nil, nil, nil, err
	}

	switch groupStatus(res.group) {
	case provider.StatusDeleting:
		return nil, nil, nil, fmt.Errorf("box %q is being deleted; wait for deletion to finish", req.Box.Name)
	case provider.StatusFailed:
		return nil, nil, nil, fmt.Errorf("resource group operation failed for box %q; check the Azure activity log", req.Box.Name)
	}

	return cfg, c, res, nil
}

// open resolves req's configuration, the subscription of its box, and the
// clients for it, and fetches the box's resources, as captured does.
func (a *azureProvider) open(ctx context.Context, req provider.Request) (*Config, *clients, *boxResources, error) {
	cfg, err := configOf(req.Config)
	if err != nil {
		return nil, nil, nil, err
	}

	c, err := a.clientsFor(cfg, req.Box)
	if err != nil {
		return nil, nil, nil, err
	}

	res, err := captured(ctx, c, req.Box)
	if err != nil {
		return nil, nil, nil, err
	}

	return cfg, c, res, nil
}

// Up implements provider.Provider.
func (a *azureProvider) Up(ctx context.Context, req provider.Request) error {
	box := req.Box
	box.EnsureResources()

	cfg, c, res, err := a.openActive(ctx, req)
	if err != nil {
		return err
	}

	if res.vm != nil {
		if err := checkResume(cfg, box, res); err != nil {
			return err
		}

		err := a.resumeVM(ctx, c, req, res.vm)
		if !errors.Is(err, errVMNotFound) {
			return err
		}
	}

	// A VM deleted outside codebox must not wedge the box: a new one is
	// built.
	if vmName := box.Resources[KeyVMName]; vmName != "" {
		a.log.Warn("the box's VM no longer exists", "name", box.Name, "vm_name", vmName)

		delete(box.Resources, KeyVMName)
	}

	box.VMID = ""

	return a.create(ctx, c, cfg, req, res)
}

// create creates the box's VM, into the box's resource group in res, or a
// new one if it has none, with the network the VM needs.
func (a *azureProvider) create(ctx context.Context, c *clients, cfg *Config, req provider.Request, res *boxResources) error {
	box := req.Box

	plan, err := checkCreate(ctx, c, cfg, req, res)
	if err != nil {
		return err
	}

	vmSize, location := plan.vmSize, plan.location
	labels := boxLabels(box, vmSize)
	rg := box.Resources[KeyResourceGroup]

	a.log.Debug("creating the box's VM", "name", box.Name, "vm_size", vmSize, "location", location,
		"image", plan.image, "settings_from", settingsSource(cfg, box))

	// What survives of the box says what it is created with, from the
	// start.
	if res.group == nil {
		req.Step("Creating resource group")

		if rg, err = a.createGroup(ctx, c, box.Name, location, labels); err != nil {
			return err
		}
	} else if err := a.retag(ctx, c, res.group, labels); err != nil {
		return err
	}

	box.Resources[KeyResourceGroup] = rg
	box.Resources[KeySubscriptionID] = c.subID
	box.Resources[KeyLocation] = location
	box.Resources[KeyVMSize] = vmSize

	// The box's network resources are created or updated: an update
	// replaces a resource's tags, and keeps those someone else gave it only
	// if it is sent them.
	if plan.vnet == nil {
		req.Step("Creating network")
	} else {
		req.Step("Updating network")
	}

	subnetID, err := a.createVNet(ctx, c, rg, location, keepOthers(labels, plan.vnet))
	if err != nil {
		return err
	}

	pipID, err := a.createPublicIP(ctx, c, rg, location, keepOthers(labels, plan.pip))
	if err != nil {
		return err
	}

	nicID, err := a.createNIC(ctx, c, rg, location, subnetID, pipID, plan.accelNet, keepOthers(labels, plan.nic))
	if err != nil {
		return err
	}

	req.Step("Creating virtual machine")

	if err := a.createVM(ctx, c, box, rg, nicID, plan, labels); err != nil {
		return err
	}

	a.log.Debug("VM created", "resource_group", rg, "vm_name", box.Resources[KeyVMName])

	return nil
}

// boxLabels returns the tags each of the resources of box, whose VM is
// created with vmSize, carries.
func boxLabels(box *provider.Box, vmSize string) map[string]string {
	return provider.Labels(box.Name, box.Profile, box.InstanceName(), map[string]string{tagVMSize: vmSize})
}

// vmSizeFor resolves the size to create the VM of box with: the one its tags
// record, unless one is given explicitly, which is how a box is resized on
// --recreate. A box rebuilt without the flags it was created with should
// keep its size, rather than silently revert to the default.
func vmSizeFor(cfg *Config, box *provider.Box) string {
	if rec := box.Resources[KeyVMSize]; rec != "" && !cfg.VMSizeSet {
		return rec
	}

	return cfg.VMSize
}

// settingsFor resolves the VM size and location for creating a box's VM.
//
// A box rebuilt inside its existing resource group -- by --recreate, or after
// its VM was deleted out of band -- must stay in the group's region: Azure
// rejects resources whose location differs from an existing group's. The
// group's location therefore always applies, and choosing a different one
// explicitly is an error. The size is vmSizeFor's.
func settingsFor(cfg *Config, box *provider.Box) (vmSize, location string, err error) {
	vmSize, location = vmSizeFor(cfg, box), cfg.Location

	if rec := box.Resources[KeyLocation]; rec != "" {
		if cfg.LocationSet && !strings.EqualFold(cfg.Location, rec) {
			return "", "", errCannotMove(box.Name, rec, cfg.Location)
		}

		location = rec
	}

	return vmSize, location, nil
}

// checkResume refuses to resume the box's VM, in res, with a size, region or
// image cfg gives explicitly that is not the VM's: a VM has those it was
// created with, and a resume would pass over the flags in silence.
func checkResume(cfg *Config, box *provider.Box, res *boxResources) error {
	// The VM's own size, which may have been changed in the portal since
	// its tag recorded it.
	size := vmSizeOf(res.vm)
	if size == "" {
		size = box.Resources[KeyVMSize]
	}

	if cfg.VMSizeSet && !strings.EqualFold(cfg.VMSize, size) {
		return fmt.Errorf("box %q has a VM of size %s, and --azure-vm-size applies only when the VM is created; "+
			"add --recreate to the command to rebuild the box's VM with size %s", box.Name, size, cfg.VMSize)
	}

	if region := deref(res.group.Location); cfg.LocationSet && !strings.EqualFold(cfg.Location, region) {
		return errCannotMove(box.Name, region, cfg.Location)
	}

	if image := imageOf(res.vm); cfg.ImageSet && !strings.EqualFold(cfg.Image, image) {
		if image == "" {
			image = "one that is not in the Fedora project's community gallery"
		}

		return fmt.Errorf("box %q has a VM created from image %s, and --azure-image applies only when the VM is "+
			"created; add --recreate to the command to rebuild the box's VM from image %s", box.Name, image,
			cfg.Image)
	}

	return nil
}

// vmSizeOf returns the size vm has.
func vmSizeOf(vm *armcompute.VirtualMachine) string {
	if p := vm.Properties; p != nil && p.HardwareProfile != nil && p.HardwareProfile.VMSize != nil {
		return string(*p.HardwareProfile.VMSize)
	}

	return ""
}

// settingsSource says where the settings of a create of box with cfg come
// from, for the log: the flags, or what the box was created with, as its
// tags say.
func settingsSource(cfg *Config, box *provider.Box) string {
	switch {
	case box.Resources[KeyVMSize] == "" && box.Resources[KeyLocation] == "":
		return "flags"
	case cfg.VMSizeSet || cfg.LocationSet:
		return "the box's tags, and flags"
	default:
		return "the box's tags"
	}
}

// CheckRebuild implements provider.Provider. It returns the error Up would
// return for creating the box's VM with req's settings -- a config of the
// wrong type, another subscription, another region, an empty size, a size
// the subscription cannot have in the box's region, an image the gallery
// does not have there, or one a VM of the size cannot boot, a resource of
// the box's that is no longer tagged as its own, a resource group deleted
// since -- reading what it needs from Azure, and changing nothing there or
// in req.Box.
func (a *azureProvider) CheckRebuild(ctx context.Context, req provider.Request) error {
	cfg, c, res, err := a.openActive(ctx, req)
	if err != nil {
		return err
	}

	_, err = checkCreate(ctx, c, cfg, req, res)

	return err
}

// createPlan is what a create of the box's VM makes it with, as checkCreate
// finds it.
type createPlan struct {
	vmSize, location string
	userData         provider.Secret

	// image is the name of the image the VM is created from, in the Fedora
	// project's community gallery.
	image string

	// diskController is the VM's disk controller: "" for Azure's default.
	diskController armcompute.DiskControllerTypes

	// accelNet is whether the VM's NIC has accelerated networking.
	accelNet bool

	// vnet, pip and nic are the tags of the box's VNet, public IP and NIC,
	// of those it has already, which the create updates; nil for those it
	// creates.
	vnet, pip, nic map[string]string
}

// checkCreate checks what creating the VM of box, whose resources as
// captured found them are res, needs before anything is created, and
// returns what to create it with: that the box's resource group, if Find
// found one, is still there, that the box is not moved to another region,
// that the subscription can have a VM of the size there, that the image is
// in the gallery there, and that a VM of the size can boot it, and that the
// network resources in the group, which the create updates, are the box's.
// Up calls it before it creates anything, and CheckRebuild before 'up
// --recreate' destroys the VM.
func checkCreate(
	ctx context.Context, c *clients, cfg *Config, req provider.Request, res *boxResources,
) (*createPlan, error) {
	box := req.Box
	if err := checkGroupGone(box, res); err != nil {
		return nil, err
	}

	userData, err := cloudinit.ForVM(req, false)
	if err != nil {
		return nil, err
	}

	vmSize, location, err := settingsFor(cfg, box)
	if err != nil {
		return nil, err
	}

	for _, f := range []struct{ flag, value string }{{"--azure-vm-size", vmSize}, {"--azure-location", location}} {
		if f.value == "" {
			return nil, fmt.Errorf("%s must not be empty", f.flag)
		}
	}

	image, err := imageFor(cfg)
	if err != nil {
		return nil, err
	}

	// An existing group's region is the one its resources must use.
	if g := res.group; g != nil && g.Location != nil && !strings.EqualFold(*g.Location, location) {
		if cfg.LocationSet {
			return nil, errCannotMove(box.Name, *g.Location, cfg.Location)
		}

		location = *g.Location
	}

	region, err := regionName(location)
	if err != nil {
		return nil, err
	}

	size, err := checkVMSize(ctx, c, vmSize, region)
	if err != nil {
		return nil, err
	}

	img, err := lookUpImage(ctx, c, image, region)
	if err != nil {
		return nil, err
	}

	controller, accelNet, err := fit(vmSize, size, img)
	if err != nil {
		return nil, err
	}

	plan := &createPlan{
		vmSize: vmSize, location: location, image: image, diskController: controller, accelNet: accelNet,
		userData: userData,
	}

	// A group this create makes has nothing in it yet.
	if res.group != nil {
		if err := checkNetwork(ctx, c, box.Name, box.Resources[KeyResourceGroup], plan); err != nil {
			return nil, err
		}
	}

	return plan, nil
}

// checkNetwork reads the VNet, public IP and NIC in rg, the resource group of
// the box called name, which a create updates under their fixed names, and
// records the tags of those that exist in plan. One that is not the box's
// refuses the create, which would otherwise take it over: someone else's
// (provider.ErrForeign), or an unrecognized claim (provider.ErrConflict).
func checkNetwork(ctx context.Context, c *clients, name, rg string, plan *createPlan) error {
	for _, r := range []struct {
		what string
		tags *map[string]string
		get  func() (map[string]*string, error)
	}{
		{"VNet", &plan.vnet, func() (map[string]*string, error) {
			resp, err := c.vnets.Get(ctx, rg, resourceName, nil)
			return resp.Tags, err
		}},
		{"public IP", &plan.pip, func() (map[string]*string, error) {
			resp, err := c.pips.Get(ctx, rg, resourceName, nil)
			return resp.Tags, err
		}},
		{"NIC", &plan.nic, func() (map[string]*string, error) {
			resp, err := c.nics.Get(ctx, rg, resourceName, nil)
			return resp.Tags, err
		}},
	} {
		azTags, err := r.get()
		if isNotFound(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("looking up %s %s in resource group %s: %w", r.what, resourceName, rg, err)
		}

		tags := tagsOf(azTags)

		switch {
		case provider.Unrecognized(tags, name):
			return fmt.Errorf("%s %s in resource group %s of box %q: %w", r.what, resourceName, rg, name, provider.ErrConflict)
		case !provider.OwnedBy(tags, name):
			return fmt.Errorf("%s %s in resource group %s of box %q is not tagged as the box's: %w; codebox does "+
				"not update it: delete it, or move it to another group, in the Azure portal", r.what, resourceName,
				rg, name, provider.ErrForeign)
		}

		*r.tags = tags
	}

	return nil
}

// checkGroupGone refuses to create anything of box, whose resources as
// captured found them are res, if Find found it a resource group that is
// gone since. The group went with everything in it, and is not created
// again: whoever deleted it, as by 'codebox rm' on another machine, meant
// the box gone. Looking for the box again finds that it is, and creates it
// afresh, in a group of a new name.
func checkGroupGone(box *provider.Box, res *boxResources) error {
	if rg := box.Resources[KeyResourceGroup]; rg != "" && res.group == nil {
		return fmt.Errorf("resource group %s of box %q was deleted since the box was looked up; run the command "+
			"again", rg, box.Name)
	}

	return nil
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

// vmIDOf is the identity of a VM as provider.Box has it: the unique ID Azure
// gives it when it is created, which a VM created again under the same name
// does not share.
func vmIDOf(vm *armcompute.VirtualMachine) string {
	if vm == nil || vm.Properties == nil || vm.Properties.VMID == nil {
		return ""
	}

	return *vm.Properties.VMID
}

// imageOf returns the name of the community gallery image vm was created
// from, or "" if it was not created from one.
func imageOf(vm *armcompute.VirtualMachine) string {
	p := vm.Properties
	if p == nil || p.StorageProfile == nil || p.StorageProfile.ImageReference == nil {
		return ""
	}

	_, image, ok := strings.Cut(deref(p.StorageProfile.ImageReference.CommunityGalleryImageID), "/Images/")
	if !ok {
		return ""
	}

	image, _, _ = strings.Cut(image, "/")

	return image
}

// resumeVM brings vm, the box's VM, to a running state. It returns
// errVMNotFound if the VM is gone by the time it is started.
func (a *azureProvider) resumeVM(ctx context.Context, c *clients, req provider.Request, vm *armcompute.VirtualMachine) error {
	box := req.Box
	rg, vmName := box.Resources[KeyResourceGroup], box.Resources[KeyVMName]

	box.VMID = vmIDOf(vm)

	a.log.Debug("resuming the box's VM", "resource_group", rg, "vm_name", vmName)

	powerState, err := a.waitForStablePowerState(ctx, c, req)
	if err != nil {
		return err
	}

	// The wait can take minutes, and the VM is started by its name: what
	// has the name once the wait is over must still be the VM found, and
	// still the box's.
	now, err := getVM(ctx, c, rg, vmName)

	switch {
	case err != nil:
		return err
	case now == nil:
		return errVMNotFound
	}

	if err := checkVM(box, vmName, now); err != nil {
		return err
	}

	// "stopped" is as stable as "deallocated": it is what a guest
	// 'poweroff' or 'az vm stop' leaves behind, and the VM is still
	// allocated and billed. Either way, the VM is started.
	if powerState != "running" {
		req.Step("Starting virtual machine")
		a.log.Debug("starting VM", "name", box.Name, "power_state", powerState)

		poller, err := c.vms.BeginStart(ctx, rg, vmName, nil)
		if _, err := await(ctx, a, "starting VM", poller, err); err != nil {
			return err
		}
	}

	box.Status = provider.StatusUp

	return nil
}

// extractPowerState finds the PowerState from a list of instance view statuses.
// Azure power state codes look like "PowerState/running", "PowerState/deallocated", etc.
func extractPowerState(statuses []*armcompute.InstanceViewStatus) string {
	for _, s := range statuses {
		if s == nil || s.Code == nil {
			continue
		}

		if strings.HasPrefix(*s.Code, "PowerState/") {
			return strings.TrimPrefix(*s.Code, "PowerState/")
		}
	}

	return "unknown"
}

// powerStateOf returns the power state of vm, fetched with its instance view.
func powerStateOf(vm *armcompute.VirtualMachine) string {
	if p := vm.Properties; p != nil && p.InstanceView != nil {
		return extractPowerState(p.InstanceView.Statuses)
	}

	return "unknown"
}

// statusOf returns the status of a box whose VM is in powerState: the VM's
// own, while it is changing.
func statusOf(powerState string) string {
	switch powerState {
	case "running":
		return provider.StatusUp
	case "deallocated", "stopped":
		return provider.StatusDown
	default:
		return powerState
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

		return fmt.Errorf("VM %s failed to provision (%s); add --recreate to the command to create it again",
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
func (a *azureProvider) waitForStablePowerState(ctx context.Context, c *clients, req provider.Request) (string, error) {
	rg, vmName := req.Box.Resources[KeyResourceGroup], req.Box.Resources[KeyVMName]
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

		if waitingOn == "" {
			req.Step("Waiting for virtual machine")
		}

		if powerState != waitingOn {
			a.log.Debug("waiting for VM to settle", "vm_name", vmName, "power_state", powerState)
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

// createGroup creates a resource group for the box called name, in
// location, tagged with labels, and returns its name.
//
// The name is new: the box's name, and a random suffix. Azure creates a
// group by creating or updating it, so one that exists under the name --
// another box's, or someone else's -- would have its tags replaced, and be
// deleted with the box. The name is looked up first, and one that is taken
// is passed over for another.
//
// The box has no network security group: its public IP is of the Standard
// SKU, which admits no inbound traffic without one, so nothing reaches the
// VM from the internet, and the box is reached over the tailnet alone. The
// public IP is for the VM's outbound traffic.
func (a *azureProvider) createGroup(
	ctx context.Context, c *clients, name, location string, labels map[string]string,
) (string, error) {
	for range groupNameAttempts {
		suffix, err := randomSuffix()
		if err != nil {
			return "", err
		}

		rg := rgPrefix + name + "-" + suffix

		_, err = c.groups.Get(ctx, rg, nil)

		switch {
		case err == nil:
			a.log.Warn("a resource group of the name chosen for the box exists; choosing another", "resource_group", rg)

			continue
		case !isNotFound(err):
			return "", fmt.Errorf("looking up resource group %s: %w", rg, err)
		}

		a.log.Debug("creating resource group", "name", rg, "location", location)

		_, err = c.groups.CreateOrUpdate(ctx, rg, armresources.ResourceGroup{
			Location: to.Ptr(location),
			Tags:     azureTags(labels),
		}, nil)
		if err != nil {
			return "", fmt.Errorf("creating resource group %s: %w", rg, err)
		}

		return rg, nil
	}

	return "", fmt.Errorf("every name tried for the resource group of box %q exists already; run the command again",
		name)
}

// retag gives group, the box's resource group, labels for codebox's tags, if
// it does not have them already, so that what survives of the box says what
// its VM is created with. Tags that are not codebox's, which someone else
// gave the group, are kept.
func (a *azureProvider) retag(
	ctx context.Context, c *clients, group *armresources.ResourceGroup, labels map[string]string,
) error {
	tags := tagsOf(group.Tags)
	want := keepOthers(labels, tags)

	if maps.Equal(tags, want) {
		return nil
	}

	rg := deref(group.Name)
	a.log.Debug("tagging resource group", "name", rg)

	resp, err := c.groups.Update(ctx, rg, armresources.ResourceGroupPatchable{Tags: azureTags(want)}, nil)
	if err != nil {
		return fmt.Errorf("tagging resource group %s: %w", rg, err)
	}

	group.Tags = resp.Tags

	return nil
}

// createVNet creates a virtual network with a default subnet and returns the subnet ID.
func (a *azureProvider) createVNet(
	ctx context.Context, c *clients, rgName, location string, tags map[string]string,
) (string, error) {
	a.log.Debug("creating VNet", "name", resourceName, "resource_group", rgName)

	vnetPoller, err := c.vnets.BeginCreateOrUpdate(ctx, rgName, resourceName, armnetwork.VirtualNetwork{
		Location: to.Ptr(location),
		Tags:     azureTags(tags),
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
func (a *azureProvider) createPublicIP(
	ctx context.Context, c *clients, rgName, location string, tags map[string]string,
) (string, error) {
	a.log.Debug("creating public IP", "name", resourceName, "resource_group", rgName)

	pipPoller, err := c.pips.BeginCreateOrUpdate(ctx, rgName, resourceName, armnetwork.PublicIPAddress{
		Location: to.Ptr(location),
		Tags:     azureTags(tags),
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

// createNIC creates a network interface attached to the given subnet and
// public IP, with accelerated networking if accelNet, and returns its ID.
func (a *azureProvider) createNIC(
	ctx context.Context, c *clients, rgName, location, subnetID, pipID string, accelNet bool, tags map[string]string,
) (string, error) {
	a.log.Debug("creating NIC", "name", resourceName, "resource_group", rgName, "accelerated_networking", accelNet)

	nicPoller, err := c.nics.BeginCreateOrUpdate(ctx, rgName, resourceName, armnetwork.Interface{
		Location: to.Ptr(location),
		Tags:     azureTags(tags),
		Properties: &armnetwork.InterfacePropertiesFormat{
			EnableAcceleratedNetworking: to.Ptr(accelNet),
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

// createVM creates the box's VM, as plan says, tagged with labels, in
// resource group rg, with the NIC nicID.
//
// The VM's name is new each time the box's VM is created, and the VM is
// created only if no VM has the name (If-None-Match): Azure creates a VM by
// creating or updating it, and would otherwise update one that has it.
// Another machine's rebuild of the box makes its own VM, then, never this
// one, and an operation on the VM Find found, by its name, acts on it alone.
//
// The VM's name is recorded in box as soon as Azure accepts the
// request, before waiting for provisioning, which takes minutes: a box whose
// wait failed has the VM, and its caller knows so.
func (a *azureProvider) createVM(
	ctx context.Context, c *clients, box *provider.Box, rg, nicID string, plan *createPlan, labels map[string]string,
) error {
	suffix, err := randomSuffix()
	if err != nil {
		return err
	}

	vmName := resourceName + "-" + suffix

	// Azure creates a Linux VM with password authentication off only with
	// a key. Nothing logs in to the box with one: the box is reached with
	// Tailscale SSH, and the key's private half is never kept.
	pubKey, err := provider.ThrowawayKey(box.Name)
	if err != nil {
		return err
	}

	a.log.Debug("creating VM", "name", vmName, "resource_group", rg, "vm_size", plan.vmSize, "image", plan.image,
		"disk_controller", plan.diskController)

	storage := &armcompute.StorageProfile{
		ImageReference: &armcompute.ImageReference{
			CommunityGalleryImageID: to.Ptr(imageID(plan.image)),
		},
		OSDisk: &armcompute.OSDisk{
			CreateOption: to.Ptr(armcompute.DiskCreateOptionTypesFromImage),
			DiskSizeGB:   to.Ptr[int32](osDiskSizeGB),
			// Azure deletes the disk with the VM, so an interrupted
			// DestroyVM cannot leave an orphaned disk still billed.
			DeleteOption: to.Ptr(armcompute.DiskDeleteOptionTypesDelete),
			ManagedDisk: &armcompute.ManagedDiskParameters{
				StorageAccountType: to.Ptr(armcompute.StorageAccountTypesStandardSSDLRS),
			},
		},
	}

	if plan.diskController != "" {
		storage.DiskControllerType = to.Ptr(plan.diskController)
	}

	vmPoller, err := c.vms.BeginCreateOrUpdate(ctx, rg, vmName, armcompute.VirtualMachine{
		Location: to.Ptr(plan.location),
		Tags:     azureTags(labels),
		Properties: &armcompute.VirtualMachineProperties{
			HardwareProfile: &armcompute.HardwareProfile{
				VMSize: to.Ptr(armcompute.VirtualMachineSizeTypes(plan.vmSize)),
			},
			DiagnosticsProfile: &armcompute.DiagnosticsProfile{
				BootDiagnostics: &armcompute.BootDiagnostics{
					Enabled: to.Ptr(true),
				},
			},
			StorageProfile: storage,
			OSProfile: &armcompute.OSProfile{
				ComputerName:  to.Ptr(resourceName),
				AdminUsername: to.Ptr(boxsetup.User),
				// The cloud-init document is custom data, which the VM is
				// given on its first boot alone. Azure serves user data to
				// the guest for as long as the VM exists, and the document
				// holds the credentials the box joins the tailnet with.
				CustomData: to.Ptr(base64.StdEncoding.EncodeToString([]byte(plan.userData.Reveal()))),
				LinuxConfiguration: &armcompute.LinuxConfiguration{
					DisablePasswordAuthentication: to.Ptr(true),
					SSH: &armcompute.SSHConfiguration{
						PublicKeys: []*armcompute.SSHPublicKey{
							{
								Path:    to.Ptr("/home/" + boxsetup.User + "/.ssh/authorized_keys"),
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
		},
	}, &armcompute.VirtualMachinesClientBeginCreateOrUpdateOptions{IfNoneMatch: to.Ptr("*")})
	if err != nil {
		return fmt.Errorf("creating VM %s: %w", vmName, err)
	}

	box.Resources[KeyVMName] = vmName

	resp, err := vmPoller.PollUntilDone(ctx, a.pollOptions())
	if err != nil {
		return fmt.Errorf("waiting for VM creation: %w", err)
	}

	box.VMID = vmIDOf(&resp.VirtualMachine)
	box.Image = plan.image
	box.Status = provider.StatusUp

	return nil
}

// Down implements provider.Provider.
func (a *azureProvider) Down(ctx context.Context, req provider.Request) error {
	box := req.Box

	_, c, res, err := a.openActive(ctx, req)
	if err != nil {
		return err
	}

	if res.vm == nil {
		a.log.Debug("the box has no VM, so there is nothing to stop", "name", box.Name)

		box.VMID, box.Status = "", provider.StatusIncomplete

		return nil
	}

	rg, vmName := box.Resources[KeyResourceGroup], box.Resources[KeyVMName]
	box.VMID = vmIDOf(res.vm)

	// 'codebox down' is safe to repeat, so a VM that is deallocated already
	// is only reported as such. One that is merely stopped, as a shutdown
	// from inside the guest leaves it, is still allocated and billed, and is
	// deallocated.
	if powerStateOf(res.vm) == "deallocated" {
		a.log.Debug("VM is already deallocated", "name", box.Name)
	} else {
		req.Step("Deallocating virtual machine")
		a.log.Debug("deallocating VM", "resource_group", rg, "vm_name", vmName)

		poller, err := c.vms.BeginDeallocate(ctx, rg, vmName, nil)
		_, err = await(ctx, a, "deallocating VM", poller, err)

		switch {
		case isNotFound(err):
			a.log.Debug("VM disappeared before it was deallocated", "resource_group", rg, "vm_name", vmName)

			box.VMID, box.Status = "", provider.StatusIncomplete

			return nil
		case err != nil:
			return err
		}
	}

	box.Status = provider.StatusDown

	return nil
}

// DestroyVM implements provider.Provider. The box's resource group, which
// survives, is first tagged with the size and profile req has, which are
// those a rebuild creates the VM with, so that one cut short once the VM is
// gone is finished with them.
//
// The rebuild that follows updates the box's network resources, and would
// refuse one that is not the box's once the VM is gone. CheckRebuild
// refused it before the rebuild was confirmed; one retagged since is
// refused here, before anything is changed.
func (a *azureProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	box := req.Box
	box.EnsureResources()

	cfg, c, res, err := a.openActive(ctx, req)
	if err != nil {
		return err
	}

	if res.group != nil {
		if err := checkNetwork(ctx, c, box.Name, box.Resources[KeyResourceGroup], &createPlan{}); err != nil {
			return err
		}

		vmSize := vmSizeFor(cfg, box)

		if err := a.retag(ctx, c, res.group, boxLabels(box, vmSize)); err != nil {
			return err
		}

		if vmSize != "" {
			box.Resources[KeyVMSize] = vmSize
		}
	}

	if res.vm != nil {
		req.Step("Deleting virtual machine and disk")

		if err := a.deleteVM(ctx, c, box.Resources[KeyResourceGroup], res.vm); err != nil {
			return err
		}
	}

	delete(box.Resources, KeyVMName)
	box.VMID, box.Status = "", provider.StatusIncomplete

	return nil
}

// deleteVM deletes vm, in resource group rg. Its OS disk goes with it: every
// VM codebox creates has its disk deleted with it (DeleteOption), and no
// disk is deleted by its name, which another disk may have since.
func (a *azureProvider) deleteVM(ctx context.Context, c *clients, rg string, vm *armcompute.VirtualMachine) error {
	vmName := deref(vm.Name)

	a.log.Debug("deleting VM", "resource_group", rg, "vm_name", vmName)

	vmPoller, err := c.vms.BeginDelete(ctx, rg, vmName, nil)
	if isNotFound(err) {
		a.log.Debug("VM disappeared before deletion", "resource_group", rg, "vm_name", vmName)

		return nil
	}

	if _, err := await(ctx, a, "deleting VM", vmPoller, err); err != nil {
		return err
	}

	a.log.Debug("VM deleted", "resource_group", rg, "vm_name", vmName)

	return nil
}

// Delete implements provider.Provider. Everything of the box's is in its
// resource group, which is deleted with everything in it at the time: a VM
// another machine's rebuild of the box made meanwhile goes with it.
func (a *azureProvider) Delete(ctx context.Context, req provider.Request) error {
	box := req.Box

	_, c, res, err := a.open(ctx, req)
	if err != nil {
		return err
	}

	rg := box.Resources[KeyResourceGroup]

	switch {
	case res.group == nil:
	case groupStatus(res.group) == provider.StatusDeleting:
		if req.BackgroundDelete {
			box.Status = provider.StatusDeleting

			return nil
		}

		req.Step("Waiting for resource group deletion")

		if err := a.waitForDeletion(ctx, c, box); err != nil {
			return err
		}
	case box.Status == provider.StatusDeleting:
		return fmt.Errorf("resource group %s is no longer being deleted; check the Azure activity log before retrying", rg)
	default:
		req.Step("Requesting resource group deletion")
		a.log.Debug("deleting resource group", "name", rg)

		poller, err := c.groups.BeginDelete(ctx, rg, nil)
		if err == nil && !poller.Done() {
			if req.BackgroundDelete {
				box.Status = provider.StatusDeleting

				return nil
			}

			req.Step("Waiting for resource group deletion")
		}

		if _, err := await(ctx, a, "deleting resource group", poller, err); err != nil && !isNotFound(err) {
			return err
		}

		a.log.Debug("resource group deleted", "name", rg)
	}

	clear(box.Resources)
	box.VMID, box.Status = "", ""

	return nil
}

// A later rm --wait has no SDK poller. Observe the original group without
// issuing another DELETE, until Azure confirms it is gone.
func (a *azureProvider) waitForDeletion(ctx context.Context, c *clients, box *provider.Box) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(orDefault(a.timing.lroPoll, 10*time.Second)):
		}

		res, err := captured(ctx, c, box)
		if err != nil {
			return err
		}

		if res.group == nil {
			return nil
		}

		if groupStatus(res.group) != provider.StatusDeleting {
			return fmt.Errorf("resource group %s still exists; check the Azure activity log before retrying", box.Resources[KeyResourceGroup])
		}
	}
}

var _ provider.DeleteWarner = (*azureProvider)(nil)

// DeleteWarning implements provider.DeleteWarner: Delete deletes the box's
// resource group, and with it whatever is in it, which may be more than
// codebox made there.
func (a *azureProvider) DeleteWarning(box *provider.Box) string {
	rg := box.Resources[KeyResourceGroup]
	if rg == "" {
		return ""
	}

	return fmt.Sprintf("Its resource group %s is deleted with everything in it, whether codebox made it or not.", rg)
}
