package azure

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	azfake "github.com/Azure/azure-sdk-for-go/sdk/azcore/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	computefake "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	networkfake "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"
	resourcesfake "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/fake"

	"github.com/plombardi89/codebox/internal/provider"
)

const testSubscription = "00000000-0000-0000-0000-0000000000aa"

// fakeAzure is an in-memory model of the Azure resources codebox manages.
//
// It plugs into the SDK's own generated fake servers, so the real provider
// code -- including pollers, pagers and error handling -- runs unchanged.
// Requests are routed to the right module's fake by the API name the SDK
// stores in each request's context.
type fakeAzure struct {
	mu       sync.Mutex
	rgs      map[string]*armresources.ResourceGroup
	vnets    map[string]*armnetwork.VirtualNetwork
	pips     map[string]*armnetwork.PublicIPAddress
	nics     map[string]*armnetwork.Interface
	vms      map[string]*fakeVM
	disks    map[string]bool
	calls    []string
	failures map[string]int
	blocks   map[string]bool

	// hooks run before the named SDK operation is handled, as something
	// done out of band at that moment.
	hooks map[string]func()

	// writes counts the requests received that change something.
	writes int

	// pageSize is the most a list of resource groups or VMs returns on a
	// page: small, so that every list is read across pages.
	pageSize int

	// groupNamesTaken is how many more resource groups looked up and not
	// found are made, someone else's, just as they are looked up: as if
	// their names were taken.
	groupNamesTaken int

	// vmNameTaken makes the next VM create find someone else's VM made
	// under the name it creates just before.
	vmNameTaken bool

	// upserts are the resource groups created over one that existed, and
	// unguarded the VMs created without If-None-Match: *. Codebox makes
	// neither: newTestProvider fails a test that does.
	upserts   []string
	unguarded []string

	// vmCreateFailsWhilePolling makes VM creation accepted but then fail
	// while the client waits for it, like a provisioning failure.
	vmCreateFailsWhilePolling bool

	// vmsCreated counts the VMs created, to give each a unique ID.
	vmsCreated int

	// skus are the resource SKUs Azure offers the subscription, as the
	// ResourceSKUsClient lists them.
	skus []*armcompute.ResourceSKU

	// images are the images in the Fedora project's community gallery, by
	// their names, in lower case: in every region.
	images map[string]*armcompute.CommunityGalleryImage
}

type fakeVM struct {
	vm         armcompute.VirtualMachine
	powerState string

	// provisioning is the VM's provisioning state; "" means succeeded.
	// keepPowerState reports the power state alongside a failed one, as
	// after a failed operation on a VM that was provisioned.
	provisioning   string
	keepPowerState bool

	// settlesTo, when set, replaces the power state once settleAfter more
	// instance views have been read, as a transient state does.
	settlesTo   string
	settleAfter int
}

func newFakeAzure() *fakeAzure {
	return &fakeAzure{
		rgs:      map[string]*armresources.ResourceGroup{},
		vnets:    map[string]*armnetwork.VirtualNetwork{},
		pips:     map[string]*armnetwork.PublicIPAddress{},
		nics:     map[string]*armnetwork.Interface{},
		vms:      map[string]*fakeVM{},
		disks:    map[string]bool{},
		failures: map[string]int{},
		blocks:   map[string]bool{},
		hooks:    map[string]func(){},
		pageSize: 2,
		skus:     fakeSKUs(),
		images:   fakeImages(),
	}
}

// The regions the fake offers VM sizes in, and the sizes it offers in each
// of them. Azure names sizes in mixed case; codebox's flags take any. Each
// runs x64 VMs of Hyper-V generation 2, with NVMe disk controllers alone,
// and accelerated networking, as Azure's v6 sizes do.
var (
	fakeRegions = []string{DefaultLocation, "eastus", "westus2", "westeurope"}
	fakeVMSizes = []string{"Standard_D2ads_v6", "Standard_D4ads_v6", "Standard_D8ads_v6"}
)

// VM sizes the fake offers, each with a catch.
const (
	// restrictedVMSize is not available to the subscription in
	// DefaultLocation, though it is in eastus.
	restrictedVMSize = "Standard_NC24ads_A100_v4"

	// zoneRestrictedVMSize is not available to the subscription in some of
	// DefaultLocation's availability zones, which a VM in no zone does not
	// need.
	zoneRestrictedVMSize = "Standard_E4ads_v6"

	// eastOnlyVMSize is offered in eastus alone. Its SKU says nothing of
	// what it runs.
	eastOnlyVMSize = "Standard_HB176rs_v4"

	// diskSKU is a SKU of another resource type, not a VM size.
	diskSKU = "Premium_LRS"

	// scsiVMSize has SCSI disk controllers alone, and runs VMs of both
	// Hyper-V generations.
	scsiVMSize = "Standard_D2s_v5"

	// armVMSize runs Arm64 VMs.
	armVMSize = "Standard_D2pds_v6"

	// gen1VMSize runs Hyper-V generation 1 VMs alone, and has no
	// accelerated networking.
	gen1VMSize = "Standard_A2_v2"
)

// Images the fake's gallery has besides DefaultImage, which is built for x64
// VMs of Hyper-V generation 2, has drivers for SCSI and NVMe, and supports
// accelerated networking, as the Fedora images do.
const (
	// armImage is DefaultImage, built for Arm64.
	armImage = "Fedora-Cloud-45-Arm64"

	// olderImage is an earlier release of DefaultImage's, which boots as it
	// does.
	olderImage = "Fedora-Cloud-44-x64"

	// scsiImage has drivers for SCSI alone, and does not say it supports
	// accelerated networking.
	scsiImage = "Fedora-Cloud-Old-x64"

	// bareImage says nothing of what boots it.
	bareImage = "Fedora-Cloud-Bare-x64"
)

// capabilities returns the capabilities of a SKU, from names and values in
// turn.
func capabilities(kv ...string) []*armcompute.ResourceSKUCapabilities {
	var out []*armcompute.ResourceSKUCapabilities

	for pair := range slices.Chunk(kv, 2) {
		out = append(out, &armcompute.ResourceSKUCapabilities{Name: to.Ptr(pair[0]), Value: to.Ptr(pair[1])})
	}

	return out
}

// v6Capabilities are those of a v6 size of Azure's, such as DefaultVMSize.
func v6Capabilities() []*armcompute.ResourceSKUCapabilities {
	return capabilities(capArch, "x64", capGenerations, "V2", capDiskControllers, "NVMe", capAccelNet, "True")
}

// fakeSKUs returns the resource SKUs the fake offers the subscription.
func fakeSKUs() []*armcompute.ResourceSKU {
	sku := func(resourceType, name, region string, restrictions ...*armcompute.ResourceSKURestrictions) *armcompute.ResourceSKU {
		return &armcompute.ResourceSKU{
			ResourceType: to.Ptr(resourceType),
			Name:         to.Ptr(name),
			Locations:    []*string{to.Ptr(region)},
			LocationInfo: []*armcompute.ResourceSKULocationInfo{{Location: to.Ptr(region)}},
			Restrictions: restrictions,
		}
	}

	withCaps := func(s *armcompute.ResourceSKU, caps []*armcompute.ResourceSKUCapabilities) *armcompute.ResourceSKU {
		s.Capabilities = caps
		return s
	}

	restriction := func(kind armcompute.ResourceSKURestrictionsType, zones ...string) *armcompute.ResourceSKURestrictions {
		return &armcompute.ResourceSKURestrictions{
			Type:   to.Ptr(kind),
			Values: []*string{to.Ptr(DefaultLocation)},
			RestrictionInfo: &armcompute.ResourceSKURestrictionInfo{
				Locations: []*string{to.Ptr(DefaultLocation)},
				Zones:     to.SliceOfPtrs(zones...),
			},
			ReasonCode: to.Ptr(armcompute.ResourceSKURestrictionsReasonCodeNotAvailableForSubscription),
		}
	}

	var skus []*armcompute.ResourceSKU

	for _, region := range fakeRegions {
		for _, size := range fakeVMSizes {
			skus = append(skus, withCaps(sku("virtualMachines", size, region), v6Capabilities()))
		}

		skus = append(skus, sku("disks", diskSKU, region))
	}

	return append(skus,
		sku("virtualMachines", restrictedVMSize, DefaultLocation,
			restriction(armcompute.ResourceSKURestrictionsTypeLocation)),
		sku("virtualMachines", restrictedVMSize, "eastus"),
		withCaps(sku("virtualMachines", zoneRestrictedVMSize, DefaultLocation,
			restriction(armcompute.ResourceSKURestrictionsTypeZone, "1", "3")), v6Capabilities()),
		sku("virtualMachines", eastOnlyVMSize, "eastus"),
		withCaps(sku("virtualMachines", scsiVMSize, DefaultLocation),
			capabilities(capArch, "x64", capGenerations, "V1,V2", capAccelNet, "True")),
		withCaps(sku("virtualMachines", armVMSize, DefaultLocation),
			capabilities(capArch, "Arm64", capGenerations, "V2", capDiskControllers, "NVMe", capAccelNet, "True")),
		withCaps(sku("virtualMachines", gen1VMSize, DefaultLocation),
			capabilities(capArch, "x64", capGenerations, "V1", capAccelNet, "False")),
	)
}

// fakeImages returns the images the fake's gallery has, by their names in
// lower case.
func fakeImages() map[string]*armcompute.CommunityGalleryImage {
	image := func(name string, props *armcompute.CommunityGalleryImageProperties) *armcompute.CommunityGalleryImage {
		return &armcompute.CommunityGalleryImage{
			Name:       to.Ptr(name),
			Properties: props,
			Identifier: &armcompute.CommunityGalleryIdentifier{UniqueID: to.Ptr(fedoraGallery + "/Images/" + name)},
		}
	}

	fedora := func(arch armcompute.Architecture, features ...*armcompute.GalleryImageFeature) *armcompute.CommunityGalleryImageProperties {
		return &armcompute.CommunityGalleryImageProperties{
			Architecture:     to.Ptr(arch),
			HyperVGeneration: to.Ptr(armcompute.HyperVGenerationV2),
			OSType:           to.Ptr(armcompute.OperatingSystemTypesLinux),
			Features:         features,
		}
	}

	feature := func(name, value string) *armcompute.GalleryImageFeature {
		return &armcompute.GalleryImageFeature{Name: to.Ptr(name), Value: to.Ptr(value)}
	}

	modern := []*armcompute.GalleryImageFeature{
		feature("IsAcceleratedNetworkSupported", "True"),
		feature("DiskControllerTypes", "SCSI, NVMe"),
		feature("SecurityType", "TrustedLaunchSupported"),
	}

	images := map[string]*armcompute.CommunityGalleryImage{}

	for _, img := range []*armcompute.CommunityGalleryImage{
		image(DefaultImage, fedora(armcompute.ArchitectureX64, modern...)),
		image(olderImage, fedora(armcompute.ArchitectureX64, modern...)),
		image(armImage, fedora(armcompute.ArchitectureArm64, modern...)),
		image(scsiImage, fedora(armcompute.ArchitectureX64)),
		image(bareImage, &armcompute.CommunityGalleryImageProperties{}),
	} {
		images[strings.ToLower(*img.Name)] = img
	}

	return images
}

// newTestProvider returns an Azure provider wired to a fresh fake. The test
// fails if the provider creates a resource group over one that exists, or a
// VM without If-None-Match: *.
func newTestProvider(t *testing.T) (*azureProvider, *fakeAzure) {
	t.Helper()

	f := newFakeAzure()
	tr := f.transport()

	p := &azureProvider{
		log: slog.New(slog.DiscardHandler),
		newCredential: func() (azcore.TokenCredential, error) {
			return fakeCredential{}, nil
		},
		clientOptions: &arm.ClientOptions{ClientOptions: policy.ClientOptions{
			Transport: tr,
			Retry:     policy.RetryOptions{MaxRetries: -1},
		}},
		timing: timing{powerPoll: time.Millisecond, powerDeadline: time.Second, lroPoll: time.Millisecond},
	}

	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()

		if len(f.upserts) > 0 {
			t.Errorf("resource groups created over existing ones: %v", f.upserts)
		}

		if len(f.unguarded) > 0 {
			t.Errorf("VMs created without If-None-Match: *: %v", f.unguarded)
		}
	})

	return p, f
}

// fakeCredential is a credential the fake takes, whatever its token.
type fakeCredential struct{}

func (fakeCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "fake", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func key(parts ...string) string {
	return strings.ToLower(strings.Join(parts, "/"))
}

func armID(rg, providerType, name string) string {
	return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/%s/%s", testSubscription, rg, providerType, name)
}

// resourceGroupOf returns the name of the resource group of the resource
// whose ARM ID is id.
func resourceGroupOf(id string) string {
	_, rest, _ := strings.Cut(id, "/resourceGroups/")
	rg, _, _ := strings.Cut(rest, "/")

	return rg
}

// failOn makes the named SDK operation (e.g.
// "VirtualMachinesClient.BeginCreateOrUpdate") fail with an HTTP error.
func (f *fakeAzure) failOn(apiName string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.failures[apiName] = status
}

// before makes fn run before the named SDK operation is handled.
func (f *fakeAzure) before(apiName string, fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.hooks[apiName] = fn
}

// blockOn makes the named SDK operation hang until its context is done.
func (f *fakeAzure) blockOn(apiName string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.blocks[apiName] = true
}

// called reports whether an SDK operation was invoked.
func (f *fakeAzure) called(apiName string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Contains(f.calls, apiName)
}

// writeCount returns how many requests that change something were received.
func (f *fakeAzure) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.writes
}

// callsSince returns the SDK operations invoked after the first n.
func (f *fakeAzure) callsSince(n int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.calls[n:])
}

// callCount returns how many SDK operations were invoked.
func (f *fakeAzure) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.calls)
}

// routingTransport sends each request to the fake for its SDK module.
type routingTransport struct {
	f        *fakeAzure
	byClient map[string]policy.Transporter
}

func (f *fakeAzure) transport() *routingTransport {
	compute := computefake.NewServerFactoryTransport(&computefake.ServerFactory{
		VirtualMachinesServer:        f.vmServer(),
		ResourceSKUsServer:           f.skuServer(),
		CommunityGalleryImagesServer: f.imageServer(),
	})
	network := networkfake.NewServerFactoryTransport(&networkfake.ServerFactory{
		VirtualNetworksServer:   f.vnetServer(),
		PublicIPAddressesServer: f.pipServer(),
		InterfacesServer:        f.nicServer(),
	})
	resources := resourcesfake.NewServerFactoryTransport(&resourcesfake.ServerFactory{
		ResourceGroupsServer: f.rgServer(),
	})

	return &routingTransport{f: f, byClient: map[string]policy.Transporter{
		"VirtualMachinesClient":        compute,
		"ResourceSKUsClient":           compute,
		"CommunityGalleryImagesClient": compute,
		"VirtualNetworksClient":        network,
		"PublicIPAddressesClient":      network,
		"InterfacesClient":             network,
		"ResourceGroupsClient":         resources,
	}}
}

func (rt *routingTransport) Do(req *http.Request) (*http.Response, error) {
	method, _ := req.Context().Value(runtime.CtxAPINameKey{}).(string)

	clientName, _, ok := strings.Cut(method, ".")
	if !ok {
		return nil, fmt.Errorf("fake azure: request without an API name: %s", req.URL)
	}

	rt.f.mu.Lock()
	rt.f.calls = append(rt.f.calls, method)

	if req.Method != http.MethodGet {
		rt.f.writes++
	}

	status, fail := rt.f.failures[method]
	block := rt.f.blocks[method]
	hook := rt.f.hooks[method]
	rt.f.mu.Unlock()

	if hook != nil {
		hook()
	}

	if block {
		<-req.Context().Done()

		return nil, req.Context().Err()
	}

	if fail {
		body := fmt.Sprintf(`{"error":{"code":"InjectedFailure","message":"injected failure for %s"}}`, method)

		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	}

	tr, ok := rt.byClient[clientName]
	if !ok {
		return nil, fmt.Errorf("fake azure: no fake registered for %s", method)
	}

	// The SDK's generated fakes must never see a request's cancellation: they
	// close their result channel when they return early on it, and the
	// goroutine still handling the request can then send on the closed
	// channel and panic. So a request canceled already fails here, as it
	// would in a real transport, and one underway runs to the end, which the
	// in-memory fakes reach at once.
	if err := req.Context().Err(); err != nil {
		return nil, err
	}

	return tr.Do(req.WithContext(context.WithoutCancel(req.Context())))
}

// pages splits items into pages of f.pageSize, of which there is always at
// least one, as Azure returns an empty list.
func pages[T any](f *fakeAzure, items []T) [][]T {
	out := [][]T{}

	for chunk := range slices.Chunk(items, max(f.pageSize, 1)) {
		out = append(out, chunk)
	}

	if len(out) == 0 {
		out = append(out, nil)
	}

	return out
}

// sortedKeys returns the keys of m in order, which the fake lists resources
// in.
func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

// --- resource groups -------------------------------------------------------

// plainTags returns tags as plain strings, under the names they have, as
// the Azure portal shows them.
func plainTags(tags map[string]*string) map[string]string {
	out := map[string]string{}

	for k, v := range tags {
		if v != nil {
			out[k] = *v
		}
	}

	return out
}

// ptrTags returns tags as an Azure resource has them.
func ptrTags(tags map[string]string) map[string]*string {
	if tags == nil {
		return nil
	}

	return azureTags(tags)
}

func (f *fakeAzure) addResourceGroup(name string, tags map[string]string) {
	f.addResourceGroupIn(name, DefaultLocation, tags)
}

func (f *fakeAzure) addResourceGroupIn(name, location string, tags map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.addResourceGroupLocked(name, location, tags)
}

// addResourceGroupLocked adds a group. f.mu must be held.
func (f *fakeAzure) addResourceGroupLocked(name, location string, tags map[string]string) {
	f.rgs[key(name)] = &armresources.ResourceGroup{
		ID:       to.Ptr(fmt.Sprintf("/subscriptions/%s/resourceGroups/%s", testSubscription, name)),
		Name:     to.Ptr(name),
		Location: to.Ptr(location),
		Tags:     ptrTags(tags),
	}
}

func (f *fakeAzure) hasResourceGroup(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, ok := f.rgs[key(name)]

	return ok
}

// groupNames returns the names of every resource group, in order.
func (f *fakeAzure) groupNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var names []string

	for _, k := range sortedKeys(f.rgs) {
		names = append(names, *f.rgs[k].Name)
	}

	return names
}

// deleteResourceGroup removes a group and everything in it, as if deleted
// out of band.
func (f *fakeAzure) deleteResourceGroup(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.deleteResourceGroupLocked(name)
}

// setGroupTags replaces a group's tags, as someone in the Azure portal might.
func (f *fakeAzure) setGroupTags(name string, tags map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if rg, ok := f.rgs[key(name)]; ok {
		rg.Tags = ptrTags(tags)
	}
}

// resourceGroupTags returns a stored group's tags as plain strings, under
// the names they have.
func (f *fakeAzure) resourceGroupTags(name string) map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()

	if rg, ok := f.rgs[key(name)]; ok {
		return plainTags(rg.Tags)
	}

	return map[string]string{}
}

// groupExistsLocked reports whether the group rg exists. f.mu must be held.
func (f *fakeAzure) groupExistsLocked(rg string) bool {
	_, ok := f.rgs[key(rg)]

	return ok
}

// tagFilterPattern matches the only filter of resource groups codebox uses,
// on a tag's value.
var tagFilterPattern = regexp.MustCompile(`^tagName eq '([^']*)' and tagValue eq '([^']*)'$`)

func (f *fakeAzure) rgServer() resourcesfake.ResourceGroupsServer {
	return resourcesfake.ResourceGroupsServer{
		CreateOrUpdate: func(
			_ context.Context, name string, params armresources.ResourceGroup, _ *armresources.ResourceGroupsClientCreateOrUpdateOptions,
		) (resp azfake.Responder[armresources.ResourceGroupsClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			// Azure updates a group that exists, as long as it is not moved
			// to another region; codebox never asks it to.
			if existing, ok := f.rgs[key(name)]; ok {
				f.upserts = append(f.upserts, name)

				if params.Location != nil && existing.Location != nil &&
					!strings.EqualFold(*existing.Location, *params.Location) {
					errResp.SetResponseError(http.StatusConflict, "InvalidResourceGroupLocation")
					return resp, errResp
				}
			}

			params.ID = to.Ptr(fmt.Sprintf("/subscriptions/%s/resourceGroups/%s", testSubscription, name))
			params.Name = to.Ptr(name)
			f.rgs[key(name)] = &params

			resp.SetResponse(http.StatusOK, armresources.ResourceGroupsClientCreateOrUpdateResponse{ResourceGroup: params}, nil)

			return resp, errResp
		},
		Get: func(
			_ context.Context, name string, _ *armresources.ResourceGroupsClientGetOptions,
		) (resp azfake.Responder[armresources.ResourceGroupsClientGetResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			if !f.groupExistsLocked(name) && f.groupNamesTaken > 0 {
				f.groupNamesTaken--
				f.addResourceGroupLocked(name, "eastus", map[string]string{"owner": "someone"})
			}

			rg, ok := f.rgs[key(name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceGroupNotFound")
				return resp, errResp
			}

			resp.SetResponse(http.StatusOK, armresources.ResourceGroupsClientGetResponse{ResourceGroup: *rg}, nil)

			return resp, errResp
		},
		// Update replaces a group's tags, as a PATCH of them does.
		Update: func(
			_ context.Context, name string, params armresources.ResourceGroupPatchable, _ *armresources.ResourceGroupsClientUpdateOptions,
		) (resp azfake.Responder[armresources.ResourceGroupsClientUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			rg, ok := f.rgs[key(name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceGroupNotFound")
				return resp, errResp
			}

			if params.Tags != nil {
				rg.Tags = params.Tags
			}

			resp.SetResponse(http.StatusOK, armresources.ResourceGroupsClientUpdateResponse{ResourceGroup: *rg}, nil)

			return resp, errResp
		},
		// NewListPager lists the groups a filter on a tag's value selects,
		// or every group without one, in pages of f.pageSize. Any other
		// filter is refused, rather than answered with every group.
		NewListPager: func(
			opts *armresources.ResourceGroupsClientListOptions,
		) (resp azfake.PagerResponder[armresources.ResourceGroupsClientListResponse]) {
			selects := func(map[string]*string) bool { return true }

			if opts != nil && opts.Filter != nil {
				m := tagFilterPattern.FindStringSubmatch(*opts.Filter)
				if m == nil {
					resp.AddResponseError(http.StatusBadRequest, "InvalidFilter")
					return resp
				}

				selects = func(tags map[string]*string) bool {
					for k, v := range tags {
						if strings.EqualFold(k, m[1]) && v != nil && *v == m[2] {
							return true
						}
					}

					return false
				}
			}

			f.mu.Lock()
			defer f.mu.Unlock()

			var groups []*armresources.ResourceGroup

			for _, k := range sortedKeys(f.rgs) {
				if rg := *f.rgs[k]; selects(rg.Tags) {
					groups = append(groups, &rg)
				}
			}

			for _, page := range pages(f, groups) {
				resp.AddPage(http.StatusOK, armresources.ResourceGroupsClientListResponse{
					ResourceGroupListResult: armresources.ResourceGroupListResult{Value: page},
				}, nil)
			}

			return resp
		},
		BeginDelete: func(
			_ context.Context, name string, _ *armresources.ResourceGroupsClientBeginDeleteOptions,
		) (resp azfake.PollerResponder[armresources.ResourceGroupsClientDeleteResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			if !f.groupExistsLocked(name) {
				errResp.SetResponseError(http.StatusNotFound, "ResourceGroupNotFound")
				return resp, errResp
			}

			f.deleteResourceGroupLocked(name)
			resp.SetTerminalResponse(http.StatusOK, armresources.ResourceGroupsClientDeleteResponse{}, nil)

			return resp, errResp
		},
	}
}

// deleteResourceGroupLocked removes a group and everything in it. f.mu must
// be held.
func (f *fakeAzure) deleteResourceGroupLocked(name string) {
	delete(f.rgs, key(name))

	prefix := key(name) + "/"

	deletePrefixed(f.vnets, prefix)
	deletePrefixed(f.pips, prefix)
	deletePrefixed(f.nics, prefix)
	deletePrefixed(f.vms, prefix)
	deletePrefixed(f.disks, prefix)
}

func deletePrefixed[V any](m map[string]V, prefix string) {
	for k := range m {
		if strings.HasPrefix(k, prefix) {
			delete(m, k)
		}
	}
}

// --- network ---------------------------------------------------------------

// noGroup refuses a resource created in the group rg, which does not exist,
// as Azure does. f.mu must be held.
func (f *fakeAzure) noGroup(rg string, errResp *azfake.ErrorResponder) bool {
	if f.groupExistsLocked(rg) {
		return false
	}

	errResp.SetResponseError(http.StatusNotFound, "ResourceGroupNotFound")

	return true
}

// The box's network resources, which have fixed names in its group, by the
// kinds the provider names them by.
const (
	kindVNet     = "VNet"
	kindPublicIP = "public IP"
	kindNIC      = "NIC"
)

// networkTagsLocked returns where the fake holds the tags of the box's
// network resource of kind in the group rg, or nil if it has none. f.mu must
// be held.
func (f *fakeAzure) networkTagsLocked(rg, kind string) *map[string]*string {
	switch kind {
	case kindVNet:
		if v, ok := f.vnets[key(rg, resourceName)]; ok {
			return &v.Tags
		}
	case kindPublicIP:
		if p, ok := f.pips[key(rg, resourceName)]; ok {
			return &p.Tags
		}
	case kindNIC:
		if n, ok := f.nics[key(rg, resourceName)]; ok {
			return &n.Tags
		}
	}

	return nil
}

// setNetworkTags replaces the tags of the box's network resource of kind in
// the group rg, as someone in the Azure portal might.
func (f *fakeAzure) setNetworkTags(t *testing.T, rg, kind string, tags map[string]string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	held := f.networkTagsLocked(rg, kind)
	if held == nil {
		t.Fatalf("group %s has no %s", rg, kind)
	}

	*held = ptrTags(tags)
}

// networkTags returns the tags of the box's network resource of kind in the
// group rg, under the names they have.
func (f *fakeAzure) networkTags(t *testing.T, rg, kind string) map[string]string {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	held := f.networkTagsLocked(rg, kind)
	if held == nil {
		t.Fatalf("group %s has no %s", rg, kind)
	}

	return plainTags(*held)
}

// nicAccelNet reports whether the box's NIC in the group rg has accelerated
// networking.
func (f *fakeAzure) nicAccelNet(t *testing.T, rg string) bool {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	nic, ok := f.nics[key(rg, resourceName)]
	if !ok {
		t.Fatalf("group %s has no NIC", rg)
	}

	p := nic.Properties

	return p != nil && p.EnableAcceleratedNetworking != nil && *p.EnableAcceleratedNetworking
}

func (f *fakeAzure) vnetServer() networkfake.VirtualNetworksServer {
	return networkfake.VirtualNetworksServer{
		BeginCreateOrUpdate: func(
			_ context.Context, rg, name string, params armnetwork.VirtualNetwork, _ *armnetwork.VirtualNetworksClientBeginCreateOrUpdateOptions,
		) (resp azfake.PollerResponder[armnetwork.VirtualNetworksClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			if f.noGroup(rg, &errResp) {
				return resp, errResp
			}

			params.ID = to.Ptr(armID(rg, "Microsoft.Network/virtualNetworks", name))
			params.Name = to.Ptr(name)

			if params.Properties != nil {
				for _, sn := range params.Properties.Subnets {
					if sn != nil && sn.Name != nil {
						sn.ID = to.Ptr(*params.ID + "/subnets/" + *sn.Name)
					}
				}
			}

			f.vnets[key(rg, name)] = &params

			resp.SetTerminalResponse(http.StatusOK, armnetwork.VirtualNetworksClientCreateOrUpdateResponse{VirtualNetwork: params}, nil)

			return resp, errResp
		},
		Get: func(
			_ context.Context, rg, name string, _ *armnetwork.VirtualNetworksClientGetOptions,
		) (resp azfake.Responder[armnetwork.VirtualNetworksClientGetResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			vnet, ok := f.vnets[key(rg, name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			resp.SetResponse(http.StatusOK, armnetwork.VirtualNetworksClientGetResponse{VirtualNetwork: *vnet}, nil)

			return resp, errResp
		},
	}
}

func (f *fakeAzure) pipServer() networkfake.PublicIPAddressesServer {
	return networkfake.PublicIPAddressesServer{
		BeginCreateOrUpdate: func(
			_ context.Context, rg, name string, params armnetwork.PublicIPAddress, _ *armnetwork.PublicIPAddressesClientBeginCreateOrUpdateOptions,
		) (resp azfake.PollerResponder[armnetwork.PublicIPAddressesClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			if f.noGroup(rg, &errResp) {
				return resp, errResp
			}

			params.ID = to.Ptr(armID(rg, "Microsoft.Network/publicIPAddresses", name))
			params.Name = to.Ptr(name)

			if params.Properties == nil {
				params.Properties = &armnetwork.PublicIPAddressPropertiesFormat{}
			}

			params.Properties.IPAddress = to.Ptr("198.51.100.10")
			f.pips[key(rg, name)] = &params

			resp.SetTerminalResponse(http.StatusOK, armnetwork.PublicIPAddressesClientCreateOrUpdateResponse{PublicIPAddress: params}, nil)

			return resp, errResp
		},
		Get: func(
			_ context.Context, rg, name string, _ *armnetwork.PublicIPAddressesClientGetOptions,
		) (resp azfake.Responder[armnetwork.PublicIPAddressesClientGetResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			pip, ok := f.pips[key(rg, name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			resp.SetResponse(http.StatusOK, armnetwork.PublicIPAddressesClientGetResponse{PublicIPAddress: *pip}, nil)

			return resp, errResp
		},
	}
}

func (f *fakeAzure) nicServer() networkfake.InterfacesServer {
	return networkfake.InterfacesServer{
		BeginCreateOrUpdate: func(
			_ context.Context, rg, name string, params armnetwork.Interface, _ *armnetwork.InterfacesClientBeginCreateOrUpdateOptions,
		) (resp azfake.PollerResponder[armnetwork.InterfacesClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			if f.noGroup(rg, &errResp) {
				return resp, errResp
			}

			params.ID = to.Ptr(armID(rg, "Microsoft.Network/networkInterfaces", name))
			params.Name = to.Ptr(name)
			f.nics[key(rg, name)] = &params

			resp.SetTerminalResponse(http.StatusOK, armnetwork.InterfacesClientCreateOrUpdateResponse{Interface: params}, nil)

			return resp, errResp
		},
		Get: func(
			_ context.Context, rg, name string, _ *armnetwork.InterfacesClientGetOptions,
		) (resp azfake.Responder[armnetwork.InterfacesClientGetResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			nic, ok := f.nics[key(rg, name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			resp.SetResponse(http.StatusOK, armnetwork.InterfacesClientGetResponse{Interface: *nic}, nil)

			return resp, errResp
		},
	}
}

// --- compute ---------------------------------------------------------------

// vmsIn returns the names of the VMs in the group rg, in order.
func (f *fakeAzure) vmsIn(rg string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var names []string

	for _, k := range sortedKeys(f.vms) {
		if strings.HasPrefix(k, key(rg)+"/") {
			names = append(names, *f.vms[k].vm.Name)
		}
	}

	return names
}

// addVM adds a VM to the group rg, as if made out of band.
func (f *fakeAzure) addVM(rg, name, powerState string, tags map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.addVMLocked(rg, name, powerState, tags)
}

// addVMLocked adds a VM. f.mu must be held.
func (f *fakeAzure) addVMLocked(rg, name, powerState string, tags map[string]string) {
	f.vmsCreated++
	id := fmt.Sprintf("00000000-0000-0000-0000-%012d", f.vmsCreated)

	f.vms[key(rg, name)] = &fakeVM{powerState: powerState, vm: armcompute.VirtualMachine{
		ID:         to.Ptr(armID(rg, "Microsoft.Compute/virtualMachines", name)),
		Name:       to.Ptr(name),
		Location:   to.Ptr(DefaultLocation),
		Tags:       ptrTags(tags),
		Properties: &armcompute.VirtualMachineProperties{VMID: to.Ptr(id)},
	}}
}

// vm reports whether the VM vmName in the group rg exists, and its power
// state.
func (f *fakeAzure) vm(rg, vmName string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.vms[key(rg, vmName)]
	if !ok {
		return "", false
	}

	return v.powerState, true
}

// model returns what the fake holds of the VM vmName in the group rg: the
// VM as it was created, failing the test if it does not exist.
func (f *fakeAzure) model(t *testing.T, rg, vmName string) armcompute.VirtualMachine {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.vms[key(rg, vmName)]
	if !ok {
		t.Fatalf("VM %s/%s does not exist", rg, vmName)
	}

	return v.vm
}

// withVM calls fn with the VM vmName in the group rg, if it exists, holding
// f.mu.
func (f *fakeAzure) withVM(rg, vmName string, fn func(*fakeVM)) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if v, ok := f.vms[key(rg, vmName)]; ok {
		fn(v)
	}
}

// setTransientPowerState puts a VM in a transient power state that becomes
// settled after the given number of further instance-view reads.
func (f *fakeAzure) setTransientPowerState(rg, vmName, transient, settled string, after int) {
	f.withVM(rg, vmName, func(v *fakeVM) { v.powerState, v.settlesTo, v.settleAfter = transient, settled, after })
}

func (f *fakeAzure) setPowerState(rg, vmName, powerState string) {
	f.withVM(rg, vmName, func(v *fakeVM) { v.powerState = powerState })
}

// setVMTags replaces a VM's tags, as someone in the Azure portal might.
func (f *fakeAzure) setVMTags(rg, vmName string, tags map[string]string) {
	f.withVM(rg, vmName, func(v *fakeVM) { v.vm.Tags = ptrTags(tags) })
}

// setProvisioningFailed marks a VM as having failed to provision, as after
// an allocation failure: Azure then reports no power state at all.
func (f *fakeAzure) setProvisioningFailed(rg, vmName string) {
	f.withVM(rg, vmName, func(v *fakeVM) { v.provisioning = "failed/AllocationFailed" })
}

// setStartFailed records a failed start of a VM: the provisioning state
// reports the failure, but the VM keeps its power state.
func (f *fakeAzure) setStartFailed(rg, vmName string) {
	f.withVM(rg, vmName, func(v *fakeVM) { v.provisioning, v.keepPowerState = "failed/AllocationFailed", true })
}

// deleteVM removes a VM, and its OS disk, as if deleted out of band.
func (f *fakeAzure) deleteVM(rg, vmName string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.vms, key(rg, vmName))
	delete(f.disks, key(rg, vmName+"_OsDisk_1"))
}

func (v *fakeVM) instanceView() *armcompute.VirtualMachineInstanceView {
	if v.provisioning != "" {
		statuses := []*armcompute.InstanceViewStatus{{
			Code:          to.Ptr("ProvisioningState/" + v.provisioning),
			DisplayStatus: to.Ptr("Provisioning failed"),
			Message:       to.Ptr("Allocation failed."),
		}}

		if v.keepPowerState {
			statuses = append(statuses, &armcompute.InstanceViewStatus{Code: to.Ptr("PowerState/" + v.powerState)})
		}

		return &armcompute.VirtualMachineInstanceView{Statuses: statuses}
	}

	return &armcompute.VirtualMachineInstanceView{
		Statuses: []*armcompute.InstanceViewStatus{
			{Code: to.Ptr("ProvisioningState/succeeded")},
			{Code: to.Ptr("PowerState/" + v.powerState)},
		},
	}
}

func (f *fakeAzure) vmServer() computefake.VirtualMachinesServer {
	return computefake.VirtualMachinesServer{
		BeginCreateOrUpdate: func(
			_ context.Context, rg, name string, params armcompute.VirtualMachine, opts *armcompute.VirtualMachinesClientBeginCreateOrUpdateOptions,
		) (resp azfake.PollerResponder[armcompute.VirtualMachinesClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			if f.noGroup(rg, &errResp) {
				return resp, errResp
			}

			if f.vmNameTaken {
				f.vmNameTaken = false
				f.addVMLocked(rg, name, "running", map[string]string{"owner": "someone"})
			}

			existing, exists := f.vms[key(rg, name)]

			guarded := opts != nil && opts.IfNoneMatch != nil && *opts.IfNoneMatch == "*"
			if !guarded {
				f.unguarded = append(f.unguarded, name)
			}

			if guarded && exists {
				errResp.SetResponseError(http.StatusPreconditionFailed, "PreconditionFailed")
				return resp, errResp
			}

			if code := f.bootProblemLocked(params); code != "" {
				errResp.SetResponseError(http.StatusBadRequest, code)
				return resp, errResp
			}

			params.ID = to.Ptr(armID(rg, "Microsoft.Compute/virtualMachines", name))
			params.Name = to.Ptr(name)

			if params.Properties != nil && params.Properties.StorageProfile != nil && params.Properties.StorageProfile.OSDisk != nil {
				params.Properties.StorageProfile.OSDisk.Name = to.Ptr(name + "_OsDisk_1")
				f.disks[key(rg, name+"_OsDisk_1")] = true
			}

			// A VM gets a new ID when it is created, not when it is
			// updated.
			if exists && existing.vm.Properties != nil {
				params.Properties.VMID = existing.vm.Properties.VMID
			} else if params.Properties != nil {
				f.vmsCreated++
				params.Properties.VMID = to.Ptr(fmt.Sprintf("00000000-0000-0000-0000-%012d", f.vmsCreated))
			}

			f.vms[key(rg, name)] = &fakeVM{vm: params, powerState: "running"}

			if f.vmCreateFailsWhilePolling {
				f.vms[key(rg, name)].powerState = "unknown"

				resp.AddNonTerminalResponse(http.StatusCreated, nil)
				resp.AddPollingError(fmt.Errorf("injected provisioning failure"))

				return resp, errResp
			}

			resp.SetTerminalResponse(http.StatusOK, armcompute.VirtualMachinesClientCreateOrUpdateResponse{VirtualMachine: params}, nil)

			return resp, errResp
		},
		// NewListPager lists the VMs in a group, in pages of f.pageSize,
		// without their instance views: Azure gives those only with a
		// filter.
		NewListPager: func(
			rg string, opts *armcompute.VirtualMachinesClientListOptions,
		) (resp azfake.PagerResponder[armcompute.VirtualMachinesClientListResponse]) {
			if opts != nil && opts.Expand != nil && opts.Filter == nil {
				resp.AddResponseError(http.StatusBadRequest, "InvalidParameter")
				return resp
			}

			f.mu.Lock()
			defer f.mu.Unlock()

			if !f.groupExistsLocked(rg) {
				resp.AddResponseError(http.StatusNotFound, "ResourceGroupNotFound")
				return resp
			}

			var vms []*armcompute.VirtualMachine

			for _, k := range sortedKeys(f.vms) {
				if strings.HasPrefix(k, key(rg)+"/") {
					vm := f.vms[k].vm
					vms = append(vms, &vm)
				}
			}

			for _, page := range pages(f, vms) {
				resp.AddPage(http.StatusOK, armcompute.VirtualMachinesClientListResponse{
					VirtualMachineListResult: armcompute.VirtualMachineListResult{Value: page},
				}, nil)
			}

			return resp
		},
		Get: func(
			_ context.Context, rg, name string, opts *armcompute.VirtualMachinesClientGetOptions,
		) (resp azfake.Responder[armcompute.VirtualMachinesClientGetResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			v, ok := f.vms[key(rg, name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			vm := v.vm
			if opts != nil && opts.Expand != nil && vm.Properties != nil {
				props := *vm.Properties
				props.InstanceView = v.instanceView()
				vm.Properties = &props
			}

			resp.SetResponse(http.StatusOK, armcompute.VirtualMachinesClientGetResponse{VirtualMachine: vm}, nil)

			return resp, errResp
		},
		InstanceView: func(
			_ context.Context, rg, name string, _ *armcompute.VirtualMachinesClientInstanceViewOptions,
		) (resp azfake.Responder[armcompute.VirtualMachinesClientInstanceViewResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			v, ok := f.vms[key(rg, name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			if v.settlesTo != "" {
				if v.settleAfter <= 0 {
					v.powerState, v.settlesTo = v.settlesTo, ""
				}

				v.settleAfter--
			}

			resp.SetResponse(http.StatusOK, armcompute.VirtualMachinesClientInstanceViewResponse{
				VirtualMachineInstanceView: *v.instanceView(),
			}, nil)

			return resp, errResp
		},
		BeginStart: func(
			_ context.Context, rg, name string, _ *armcompute.VirtualMachinesClientBeginStartOptions,
		) (resp azfake.PollerResponder[armcompute.VirtualMachinesClientStartResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			v, ok := f.vms[key(rg, name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			v.powerState = "running"
			v.provisioning, v.keepPowerState = "", false

			resp.SetTerminalResponse(http.StatusOK, armcompute.VirtualMachinesClientStartResponse{}, nil)

			return resp, errResp
		},
		BeginDeallocate: func(
			_ context.Context, rg, name string, _ *armcompute.VirtualMachinesClientBeginDeallocateOptions,
		) (resp azfake.PollerResponder[armcompute.VirtualMachinesClientDeallocateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			v, ok := f.vms[key(rg, name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			v.powerState = "deallocated"

			resp.SetTerminalResponse(http.StatusOK, armcompute.VirtualMachinesClientDeallocateResponse{}, nil)

			return resp, errResp
		},
		BeginDelete: func(
			_ context.Context, rg, name string, _ *armcompute.VirtualMachinesClientBeginDeleteOptions,
		) (resp azfake.PollerResponder[armcompute.VirtualMachinesClientDeleteResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			v, ok := f.vms[key(rg, name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			delete(f.vms, key(rg, name))

			// Azure deletes the VM's OS disk with it if the VM was created
			// to have it deleted, and keeps it otherwise.
			if p := v.vm.Properties; p != nil && p.StorageProfile != nil && p.StorageProfile.OSDisk != nil &&
				p.StorageProfile.OSDisk.DeleteOption != nil &&
				*p.StorageProfile.OSDisk.DeleteOption == armcompute.DiskDeleteOptionTypesDelete {
				delete(f.disks, key(rg, name+"_OsDisk_1"))
			}

			resp.SetTerminalResponse(http.StatusOK, armcompute.VirtualMachinesClientDeleteResponse{}, nil)

			return resp, errResp
		},
	}
}

// hasOSDisk reports whether the OS disk of the VM vmName in the group rg
// exists.
func (f *fakeAzure) hasOSDisk(rg, vmName string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.disks[key(rg, vmName+"_OsDisk_1")]
}

// skuLocked returns the SKU of the VM size name in region, or nil if the
// fake offers none. f.mu must be held.
func (f *fakeAzure) skuLocked(name, region string) *armcompute.ResourceSKU {
	for _, sku := range f.skus {
		if strings.EqualFold(deref(sku.ResourceType), vmSKUType) && strings.EqualFold(deref(sku.Name), name) &&
			slices.ContainsFunc(sku.Locations, func(l *string) bool { return strings.EqualFold(*l, region) }) {
			return sku
		}
	}

	return nil
}

// bootProblemLocked returns the code of the error Azure refuses to create vm
// with because of what a VM of its size boots with, or "" if it has none:
// a disk controller the size does not have, which is SCSI unless the VM
// says otherwise, or a NIC with accelerated networking on a size without
// it. f.mu must be held.
func (f *fakeAzure) bootProblemLocked(vm armcompute.VirtualMachine) string {
	p := vm.Properties
	if p == nil || p.HardwareProfile == nil || p.HardwareProfile.VMSize == nil {
		return ""
	}

	sku := f.skuLocked(string(*p.HardwareProfile.VMSize), deref(vm.Location))
	if sku == nil {
		return ""
	}

	caps := map[string]string{}

	for _, c := range sku.Capabilities {
		caps[*c.Name] = *c.Value
	}

	controllers := listOf(caps[capDiskControllers])
	if len(controllers) == 0 {
		controllers = []string{"SCSI"}
	}

	controller := "SCSI"
	if p.StorageProfile != nil && p.StorageProfile.DiskControllerType != nil {
		controller = string(*p.StorageProfile.DiskControllerType)
	}

	if !containsFold(controllers, controller) {
		return "InvalidParameter"
	}

	if p.NetworkProfile != nil && caps[capAccelNet] != "True" {
		for _, ref := range p.NetworkProfile.NetworkInterfaces {
			id := deref(ref.ID)

			if nic, ok := f.nics[key(resourceGroupOf(id), id[strings.LastIndex(id, "/")+1:])]; ok &&
				nic.Properties != nil && nic.Properties.EnableAcceleratedNetworking != nil &&
				*nic.Properties.EnableAcceleratedNetworking {
				return "VMSizeIsNotPermittedToEnableAcceleratedNetworking"
			}
		}
	}

	return ""
}

// imageServer answers for the images in f.images, in the Fedora project's
// community gallery, in every region the fake has: any other is not found.
func (f *fakeAzure) imageServer() computefake.CommunityGalleryImagesServer {
	return computefake.CommunityGalleryImagesServer{
		Get: func(
			_ context.Context, location, gallery, name string, _ *armcompute.CommunityGalleryImagesClientGetOptions,
		) (resp azfake.Responder[armcompute.CommunityGalleryImagesClientGetResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			img, ok := f.images[strings.ToLower(name)]
			if !ok || !strings.EqualFold(gallery, fedoraGalleryName) || !slices.Contains(fakeRegions, location) {
				errResp.SetResponseError(http.StatusNotFound, "GalleryImageNotFound")
				return resp, errResp
			}

			found := *img
			found.Location = to.Ptr(location)

			resp.SetResponse(http.StatusOK, armcompute.CommunityGalleryImagesClientGetResponse{
				CommunityGalleryImage: found,
			}, nil)

			return resp, errResp
		},
	}
}

// skuServer lists the SKUs in f.skus offered in a location, as Azure does
// for a filter "location eq '<location>'", which is the only filter it
// supports: anything else is refused, rather than answered with every
// region's. The SKUs come in two pages, as a long list does.
func (f *fakeAzure) skuServer() computefake.ResourceSKUsServer {
	return computefake.ResourceSKUsServer{
		NewListPager: func(
			opts *armcompute.ResourceSKUsClientListOptions,
		) (resp azfake.PagerResponder[armcompute.ResourceSKUsClientListResponse]) {
			var location string

			if opts != nil && opts.Filter != nil {
				if rest, ok := strings.CutPrefix(*opts.Filter, "location eq '"); ok {
					location, _ = strings.CutSuffix(rest, "'")
				}
			}

			if location == "" || strings.ContainsAny(location, "' ") {
				resp.AddResponseError(http.StatusBadRequest, "InvalidFilter")
				return resp
			}

			f.mu.Lock()
			defer f.mu.Unlock()

			var offered []*armcompute.ResourceSKU

			for _, sku := range f.skus {
				if slices.ContainsFunc(sku.Locations, func(l *string) bool { return strings.EqualFold(*l, location) }) {
					offered = append(offered, sku)
				}
			}

			half := len(offered) / 2

			resp.AddPage(http.StatusOK, armcompute.ResourceSKUsClientListResponse{
				ResourceSKUsResult: armcompute.ResourceSKUsResult{Value: offered[:half]},
			}, nil)
			resp.AddPage(http.StatusOK, armcompute.ResourceSKUsClientListResponse{
				ResourceSKUsResult: armcompute.ResourceSKUsResult{Value: offered[half:]},
			}, nil)

			return resp
		},
	}
}

// vmSettings returns the location and size of box's VM.
func (f *fakeAzure) vmSettings(t *testing.T, box *provider.Box) (location, size string) {
	t.Helper()

	vm := f.model(t, box.Resources[KeyResourceGroup], box.Resources[KeyVMName])

	if p := vm.Properties; p != nil && p.HardwareProfile != nil && p.HardwareProfile.VMSize != nil {
		size = string(*p.HardwareProfile.VMSize)
	}

	return deref(vm.Location), size
}
