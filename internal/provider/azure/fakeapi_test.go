package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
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
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault"
	keyvaultfake "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	networkfake "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"
	resourcesfake "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	secretsfake "github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets/fake"
)

const (
	testSubscription = "00000000-0000-0000-0000-0000000000aa"
	testObjectID     = "00000000-0000-0000-0000-0000000000bb"
	testTenantID     = "00000000-0000-0000-0000-0000000000cc"
)

// fakeAzure is an in-memory model of the Azure resources codebox manages.
//
// It plugs into the SDK's own generated fake servers, so the real provider
// code -- including pollers, pagers and error handling -- runs unchanged.
// Requests are routed to the right module's fake by the API name the SDK
// stores in each request's context.
type fakeAzure struct {
	mu            sync.Mutex
	rgs           map[string]*armresources.ResourceGroup
	nsgs          map[string]*armnetwork.SecurityGroup
	pips          map[string]*armnetwork.PublicIPAddress
	nics          map[string]*armnetwork.Interface
	vms           map[string]*fakeVM
	disks         map[string]bool
	vaults        map[string]string // vault name -> resource group
	deletedVaults map[string]string // vault name -> original vault ARM ID
	secrets       map[string]map[string]string
	calls         []string
	failures      map[string]int
	blocks        map[string]bool

	// hooks run before the named SDK operation is handled, as something
	// done out of band at that moment.
	hooks map[string]func()

	// writes counts the requests received that change something, and
	// onWrite, if set, is called as each arrives.
	writes  int
	onWrite func()

	// vmCreateFailsWhilePolling makes VM creation accepted but then fail
	// while the client waits for it, like a provisioning failure.
	vmCreateFailsWhilePolling bool

	// vmsCreated counts the VMs created, to give each a unique ID.
	vmsCreated int

	// skus are the resource SKUs Azure offers the subscription, as the
	// ResourceSKUsClient lists them.
	skus []*armcompute.ResourceSKU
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

type vaultHostKey struct{}

func newFakeAzure() *fakeAzure {
	return &fakeAzure{
		rgs:           map[string]*armresources.ResourceGroup{},
		nsgs:          map[string]*armnetwork.SecurityGroup{},
		pips:          map[string]*armnetwork.PublicIPAddress{},
		nics:          map[string]*armnetwork.Interface{},
		vms:           map[string]*fakeVM{},
		disks:         map[string]bool{},
		vaults:        map[string]string{},
		deletedVaults: map[string]string{},
		secrets:       map[string]map[string]string{},
		failures:      map[string]int{},
		blocks:        map[string]bool{},
		hooks:         map[string]func(){},
		skus:          fakeSKUs(),
	}
}

// The regions the fake offers VM sizes in, and the sizes it offers in each
// of them. Azure names sizes in mixed case; codebox's flags take any.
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

	// eastOnlyVMSize is offered in eastus alone.
	eastOnlyVMSize = "Standard_HB176rs_v4"

	// diskSKU is a SKU of another resource type, not a VM size.
	diskSKU = "Premium_LRS"
)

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
			skus = append(skus, sku("virtualMachines", size, region))
		}

		skus = append(skus, sku("disks", diskSKU, region))
	}

	return append(skus,
		sku("virtualMachines", restrictedVMSize, DefaultLocation,
			restriction(armcompute.ResourceSKURestrictionsTypeLocation)),
		sku("virtualMachines", restrictedVMSize, "eastus"),
		sku("virtualMachines", zoneRestrictedVMSize, DefaultLocation,
			restriction(armcompute.ResourceSKURestrictionsTypeZone, "1", "3")),
		sku("virtualMachines", eastOnlyVMSize, "eastus"),
	)
}

// newTestProvider returns an Azure provider wired to a fresh fake.
func newTestProvider(t *testing.T) (*azureProvider, *fakeAzure) {
	t.Helper()

	f := newFakeAzure()
	tr := f.transport()

	p := &azureProvider{
		log: slog.New(slog.DiscardHandler),
		newCredential: func() (azcore.TokenCredential, error) {
			return claimsCredential{"oid": testObjectID, "tid": testTenantID}, nil
		},
		clientOptions: &arm.ClientOptions{ClientOptions: policy.ClientOptions{
			Transport: tr,
			Retry:     policy.RetryOptions{MaxRetries: -1},
		}},
		secretsOptions: &azsecrets.ClientOptions{ClientOptions: policy.ClientOptions{
			Transport: tr,
			Retry:     policy.RetryOptions{MaxRetries: -1},
		}},
		timing: timing{powerPoll: time.Millisecond, powerDeadline: time.Second, lroPoll: time.Millisecond},
	}

	return p, f
}

// claimsCredential returns an unsigned JWT carrying the given claims.
type claimsCredential map[string]string

func (c claimsCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	payload, err := json.Marshal(c)

	return azcore.AccessToken{Token: "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"}, err
}

func key(parts ...string) string {
	return strings.ToLower(strings.Join(parts, "/"))
}

func armID(rg, providerType, name string) string {
	return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/%s/%s", testSubscription, rg, providerType, name)
}

// failOn makes the named SDK operation (e.g.
// "VirtualMachinesClient.BeginCreateOrUpdate") fail with an HTTP error.
func (f *fakeAzure) failOn(apiName string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.failures[apiName] = status
}

// stopFailing undoes failOn.
func (f *fakeAzure) stopFailing(apiName string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.failures, apiName)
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

	for _, c := range f.calls {
		if c == apiName {
			return true
		}
	}

	return false
}

// callCount returns how many SDK operations have been invoked.
func (f *fakeAzure) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.calls)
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

// routingTransport sends each request to the fake for its SDK module.
type routingTransport struct {
	f        *fakeAzure
	byClient map[string]policy.Transporter
}

func (f *fakeAzure) transport() *routingTransport {
	compute := computefake.NewServerFactoryTransport(&computefake.ServerFactory{
		VirtualMachinesServer: f.vmServer(),
		DisksServer:           f.diskServer(),
		ResourceSKUsServer:    f.skuServer(),
	})
	network := networkfake.NewServerFactoryTransport(&networkfake.ServerFactory{
		SecurityGroupsServer:    f.nsgServer(),
		VirtualNetworksServer:   f.vnetServer(),
		PublicIPAddressesServer: f.pipServer(),
		InterfacesServer:        f.nicServer(),
	})
	resources := resourcesfake.NewServerFactoryTransport(&resourcesfake.ServerFactory{
		ResourceGroupsServer: f.rgServer(),
	})
	keyvault := keyvaultfake.NewServerFactoryTransport(&keyvaultfake.ServerFactory{
		VaultsServer: f.vaultServer(),
	})
	secrets := secretsfake.NewServerTransport(f.secretsServer())

	return &routingTransport{f: f, byClient: map[string]policy.Transporter{
		"VirtualMachinesClient":   compute,
		"DisksClient":             compute,
		"ResourceSKUsClient":      compute,
		"SecurityGroupsClient":    network,
		"VirtualNetworksClient":   network,
		"PublicIPAddressesClient": network,
		"InterfacesClient":        network,
		"ResourceGroupsClient":    resources,
		"VaultsClient":            keyvault,
		"Client":                  secrets,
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

	var onWrite func()

	if req.Method != http.MethodGet {
		rt.f.writes++
		onWrite = rt.f.onWrite
	}

	status, fail := rt.f.failures[method]
	block := rt.f.blocks[method]
	hook := rt.f.hooks[method]
	rt.f.mu.Unlock()

	if onWrite != nil {
		onWrite()
	}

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

	// Key Vault data-plane fakes do not see the vault's host name, so carry
	// it in the context to keep secrets from different vaults apart.
	ctx := context.WithValue(context.WithoutCancel(req.Context()), vaultHostKey{}, req.URL.Host)

	return tr.Do(req.WithContext(ctx))
}

// --- resource groups -------------------------------------------------------

func (f *fakeAzure) addResourceGroup(name string, tags map[string]*string) {
	f.addResourceGroupIn(name, DefaultLocation, tags)
}

func (f *fakeAzure) addResourceGroupIn(name, location string, tags map[string]*string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.rgs[key(name)] = &armresources.ResourceGroup{
		ID:       to.Ptr(fmt.Sprintf("/subscriptions/%s/resourceGroups/%s", testSubscription, name)),
		Name:     to.Ptr(name),
		Location: to.Ptr(location),
		Tags:     tags,
	}
}

func (f *fakeAzure) hasResourceGroup(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, ok := f.rgs[key(name)]

	return ok
}

// deleteResourceGroup removes a group and everything in it, as if deleted
// out of band.
func (f *fakeAzure) deleteResourceGroup(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.deleteResourceGroupLocked(name)
}

func (f *fakeAzure) rgServer() resourcesfake.ResourceGroupsServer {
	return resourcesfake.ResourceGroupsServer{
		CreateOrUpdate: func(
			_ context.Context, name string, params armresources.ResourceGroup, _ *armresources.ResourceGroupsClientCreateOrUpdateOptions,
		) (resp azfake.Responder[armresources.ResourceGroupsClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			// Azure refuses to move an existing group to another region.
			if existing, ok := f.rgs[key(name)]; ok && params.Location != nil && existing.Location != nil &&
				!strings.EqualFold(*existing.Location, *params.Location) {
				errResp.SetResponseError(http.StatusConflict, "InvalidResourceGroupLocation")
				return resp, errResp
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

			rg, ok := f.rgs[key(name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceGroupNotFound")
				return resp, errResp
			}

			resp.SetResponse(http.StatusOK, armresources.ResourceGroupsClientGetResponse{ResourceGroup: *rg}, nil)

			return resp, errResp
		},
		BeginDelete: func(
			_ context.Context, name string, _ *armresources.ResourceGroupsClientBeginDeleteOptions,
		) (resp azfake.PollerResponder[armresources.ResourceGroupsClientDeleteResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			if _, ok := f.rgs[key(name)]; !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceGroupNotFound")
				return resp, errResp
			}

			f.deleteResourceGroupLocked(name)
			resp.SetTerminalResponse(http.StatusOK, armresources.ResourceGroupsClientDeleteResponse{}, nil)

			return resp, errResp
		},
		NewListPager: func(
			_ *armresources.ResourceGroupsClientListOptions,
		) (resp azfake.PagerResponder[armresources.ResourceGroupsClientListResponse]) {
			f.mu.Lock()
			defer f.mu.Unlock()

			var page armresources.ResourceGroupsClientListResponse

			for _, rg := range f.rgs {
				c := *rg
				page.Value = append(page.Value, &c)
			}

			resp.AddPage(http.StatusOK, page, nil)

			return resp
		},
	}
}

// deleteResourceGroupLocked removes a group and everything in it. Vaults are
// soft-deleted, as in Azure. f.mu must be held.
func (f *fakeAzure) deleteResourceGroupLocked(name string) {
	delete(f.rgs, key(name))

	prefix := key(name) + "/"

	deletePrefixed(f.nsgs, prefix)
	deletePrefixed(f.pips, prefix)
	deletePrefixed(f.nics, prefix)
	deletePrefixed(f.vms, prefix)
	deletePrefixed(f.disks, prefix)

	for vault, rg := range f.vaults {
		if strings.EqualFold(rg, name) {
			delete(f.vaults, vault)
			f.deletedVaults[vault] = armID(rg, "Microsoft.KeyVault/vaults", vault)
		}
	}
}

func deletePrefixed[V any](m map[string]V, prefix string) {
	for k := range m {
		if strings.HasPrefix(k, prefix) {
			delete(m, k)
		}
	}
}

// --- network ---------------------------------------------------------------

// detachNSG removes the box's security group from everything it protects, as
// someone editing the NIC in the portal would.
func (f *fakeAzure) detachNSG(rg string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if nsg, ok := f.nsgs[key(rg, resourceName)]; ok && nsg.Properties != nil {
		nsg.Properties.NetworkInterfaces = nil
		nsg.Properties.Subnets = nil
	}

	if nic, ok := f.nics[key(rg, resourceName)]; ok && nic.Properties != nil {
		nic.Properties.NetworkSecurityGroup = nil
	}
}

// deleteNSG removes the box's security group, as someone who first detached
// it in the portal could; Azure refuses to delete a group still in use.
func (f *fakeAzure) deleteNSG(rg string) {
	f.detachNSG(rg)

	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.nsgs, key(rg, resourceName))
}

// attachNSGTo attaches the box's security group to something besides the
// box's network interface, such as another VM's interface or a subnet.
func (f *fakeAzure) attachNSGTo(rg, nicID, subnetID string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	nsg, ok := f.nsgs[key(rg, resourceName)]
	if !ok || nsg.Properties == nil {
		return
	}

	if nicID != "" {
		nsg.Properties.NetworkInterfaces = append(nsg.Properties.NetworkInterfaces, &armnetwork.Interface{ID: to.Ptr(nicID)})
	}

	if subnetID != "" {
		nsg.Properties.Subnets = append(nsg.Properties.Subnets, &armnetwork.Subnet{ID: to.Ptr(subnetID)})
	}
}

// pointNICAt makes the box's network interface go through the security group
// nsgID instead of the box's own, as someone editing it in the portal could.
func (f *fakeAzure) pointNICAt(rg, nsgID string) {
	f.detachNSG(rg)

	f.mu.Lock()
	defer f.mu.Unlock()

	if nic, ok := f.nics[key(rg, resourceName)]; ok && nic.Properties != nil {
		nic.Properties.NetworkSecurityGroup = &armnetwork.SecurityGroup{ID: to.Ptr(nsgID)}
	}
}

func (f *fakeAzure) nsg(rg string) (*armnetwork.SecurityGroup, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	nsg, ok := f.nsgs[key(rg, resourceName)]

	return nsg, ok
}

func (f *fakeAzure) nsgServer() networkfake.SecurityGroupsServer {
	return networkfake.SecurityGroupsServer{
		BeginCreateOrUpdate: func(
			_ context.Context, rg, name string, params armnetwork.SecurityGroup, _ *armnetwork.SecurityGroupsClientBeginCreateOrUpdateOptions,
		) (resp azfake.PollerResponder[armnetwork.SecurityGroupsClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			params.ID = to.Ptr(armID(rg, "Microsoft.Network/networkSecurityGroups", name))
			params.Name = to.Ptr(name)

			// What the group is attached to is read-only, maintained by
			// Azure from the other side; an update does not change it.
			if existing, ok := f.nsgs[key(rg, name)]; ok && existing.Properties != nil {
				if params.Properties == nil {
					params.Properties = &armnetwork.SecurityGroupPropertiesFormat{}
				}

				params.Properties.NetworkInterfaces = existing.Properties.NetworkInterfaces
				params.Properties.Subnets = existing.Properties.Subnets
			}

			f.nsgs[key(rg, name)] = &params

			resp.SetTerminalResponse(http.StatusOK, armnetwork.SecurityGroupsClientCreateOrUpdateResponse{SecurityGroup: params}, nil)

			return resp, errResp
		},
		Get: func(
			_ context.Context, rg, name string, _ *armnetwork.SecurityGroupsClientGetOptions,
		) (resp azfake.Responder[armnetwork.SecurityGroupsClientGetResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			nsg, ok := f.nsgs[key(rg, name)]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			resp.SetResponse(http.StatusOK, armnetwork.SecurityGroupsClientGetResponse{SecurityGroup: *nsg}, nil)

			return resp, errResp
		},
	}
}

func (f *fakeAzure) vnetServer() networkfake.VirtualNetworksServer {
	return networkfake.VirtualNetworksServer{
		BeginCreateOrUpdate: func(
			_ context.Context, rg, name string, params armnetwork.VirtualNetwork, _ *armnetwork.VirtualNetworksClientBeginCreateOrUpdateOptions,
		) (resp azfake.PollerResponder[armnetwork.VirtualNetworksClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			params.ID = to.Ptr(armID(rg, "Microsoft.Network/virtualNetworks", name))
			params.Name = to.Ptr(name)

			if params.Properties != nil {
				for _, sn := range params.Properties.Subnets {
					if sn != nil && sn.Name != nil {
						sn.ID = to.Ptr(*params.ID + "/subnets/" + *sn.Name)
					}
				}
			}

			resp.SetTerminalResponse(http.StatusOK, armnetwork.VirtualNetworksClientCreateOrUpdateResponse{VirtualNetwork: params}, nil)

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

			params.ID = to.Ptr(armID(rg, "Microsoft.Network/networkInterfaces", name))
			params.Name = to.Ptr(name)
			f.nics[key(rg, name)] = &params

			// Azure lists the NICs a security group is attached to on the
			// group itself.
			if params.Properties != nil && params.Properties.NetworkSecurityGroup != nil &&
				params.Properties.NetworkSecurityGroup.ID != nil {
				id := *params.Properties.NetworkSecurityGroup.ID
				if nsg, ok := f.nsgs[key(rg, id[strings.LastIndex(id, "/")+1:])]; ok && nsg.Properties != nil &&
					!slices.ContainsFunc(nsg.Properties.NetworkInterfaces, func(n *armnetwork.Interface) bool {
						return n.ID != nil && *n.ID == *params.ID
					}) {
					nsg.Properties.NetworkInterfaces = append(nsg.Properties.NetworkInterfaces,
						&armnetwork.Interface{ID: params.ID})
				}
			}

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

// addVM seeds the box's VM in a power state.
func (f *fakeAzure) addVM(rg, powerState string) {
	name := resourceName

	f.mu.Lock()
	defer f.mu.Unlock()

	f.vms[key(rg, name)] = &fakeVM{
		vm: armcompute.VirtualMachine{
			ID:       to.Ptr(armID(rg, "Microsoft.Compute/virtualMachines", name)),
			Name:     to.Ptr(name),
			Location: to.Ptr(DefaultLocation),
			Properties: &armcompute.VirtualMachineProperties{
				VMID: to.Ptr("00000000-0000-0000-0000-0000000000ff"),
				HardwareProfile: &armcompute.HardwareProfile{
					VMSize: to.Ptr(armcompute.VirtualMachineSizeTypes(DefaultVMSize)),
				},
				StorageProfile: &armcompute.StorageProfile{
					OSDisk: &armcompute.OSDisk{Name: to.Ptr(name + "_OsDisk_1")},
				},
			},
		},
		powerState: powerState,
	}
	f.disks[key(rg, name+"_OsDisk_1")] = true
}

// vm reports whether the box's VM exists and its power state.
func (f *fakeAzure) vm(rg string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.vms[key(rg, resourceName)]
	if !ok {
		return "", false
	}

	return v.powerState, true
}

// setTransientPowerState puts the box's VM in a transient power state that
// becomes settled after the given number of further instance-view reads.
func (f *fakeAzure) setTransientPowerState(rg, transient, settled string, after int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if v, ok := f.vms[key(rg, resourceName)]; ok {
		v.powerState, v.settlesTo, v.settleAfter = transient, settled, after
	}
}

func (f *fakeAzure) setPowerState(rg, powerState string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if v, ok := f.vms[key(rg, resourceName)]; ok {
		v.powerState = powerState
	}
}

// setProvisioningFailed marks the box's VM as having failed to provision, as
// after an allocation failure: Azure then reports no power state at all.
func (f *fakeAzure) setProvisioningFailed(rg string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if v, ok := f.vms[key(rg, resourceName)]; ok {
		v.provisioning = "failed/AllocationFailed"
	}
}

// setStartFailed records a failed start of the box's VM: the provisioning
// state reports the failure, but the VM keeps its power state.
func (f *fakeAzure) setStartFailed(rg string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if v, ok := f.vms[key(rg, resourceName)]; ok {
		v.provisioning = "failed/AllocationFailed"
		v.keepPowerState = true
	}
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
			_ context.Context, rg, name string, params armcompute.VirtualMachine, _ *armcompute.VirtualMachinesClientBeginCreateOrUpdateOptions,
		) (resp azfake.PollerResponder[armcompute.VirtualMachinesClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			params.ID = to.Ptr(armID(rg, "Microsoft.Compute/virtualMachines", name))
			params.Name = to.Ptr(name)

			if params.Properties != nil && params.Properties.StorageProfile != nil && params.Properties.StorageProfile.OSDisk != nil {
				params.Properties.StorageProfile.OSDisk.Name = to.Ptr(name + "_OsDisk_1")
				f.disks[key(rg, name+"_OsDisk_1")] = true
			}

			// A VM gets a new ID when it is created, not when it is
			// updated.
			if existing, ok := f.vms[key(rg, name)]; ok && existing.vm.Properties != nil {
				params.Properties.VMID = existing.vm.Properties.VMID
			} else if params.Properties != nil {
				f.vmsCreated++
				params.Properties.VMID = to.Ptr(fmt.Sprintf("00000000-0000-0000-0000-%012d", f.vmsCreated))
			}

			f.vms[key(rg, name)] = &fakeVM{vm: params, powerState: "running"}

			if f.vmCreateFailsWhilePolling {
				f.vms[key(rg, name)].powerState = "unknown"

				resp.AddNonTerminalResponse(http.StatusCreated, nil)
				resp.AddPollingError(errors.New("injected provisioning failure"))

				return resp, errResp
			}

			resp.SetTerminalResponse(http.StatusOK, armcompute.VirtualMachinesClientCreateOrUpdateResponse{VirtualMachine: params}, nil)

			return resp, errResp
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

			if _, ok := f.vms[key(rg, name)]; !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			delete(f.vms, key(rg, name))
			resp.SetTerminalResponse(http.StatusOK, armcompute.VirtualMachinesClientDeleteResponse{}, nil)

			return resp, errResp
		},
	}
}

// hasOSDisk reports whether the box's VM's OS disk exists.
func (f *fakeAzure) hasOSDisk(rg string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.disks[key(rg, resourceName+"_OsDisk_1")]
}

func (f *fakeAzure) diskServer() computefake.DisksServer {
	return computefake.DisksServer{
		BeginDelete: func(
			_ context.Context, rg, name string, _ *armcompute.DisksClientBeginDeleteOptions,
		) (resp azfake.PollerResponder[armcompute.DisksClientDeleteResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			if !f.disks[key(rg, name)] {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			delete(f.disks, key(rg, name))
			resp.SetTerminalResponse(http.StatusOK, armcompute.DisksClientDeleteResponse{}, nil)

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

// --- key vault -------------------------------------------------------------

func (f *fakeAzure) hasVault(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, ok := f.vaults[name]

	return ok
}

// addDeletedVault seeds a soft-deleted vault that belonged to vaultID.
func (f *fakeAzure) addDeletedVault(name, vaultID string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.deletedVaults[name] = vaultID
}

func (f *fakeAzure) vaultServer() keyvaultfake.VaultsServer {
	return keyvaultfake.VaultsServer{
		BeginCreateOrUpdate: func(
			_ context.Context, rg, name string, params armkeyvault.VaultCreateOrUpdateParameters, _ *armkeyvault.VaultsClientBeginCreateOrUpdateOptions,
		) (resp azfake.PollerResponder[armkeyvault.VaultsClientCreateOrUpdateResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			if _, deleted := f.deletedVaults[name]; deleted {
				errResp.SetResponseError(http.StatusConflict, "ConflictError")
				return resp, errResp
			}

			f.vaults[name] = rg
			resp.SetTerminalResponse(http.StatusOK, armkeyvault.VaultsClientCreateOrUpdateResponse{Vault: armkeyvault.Vault{
				ID:       to.Ptr(armID(rg, "Microsoft.KeyVault/vaults", name)),
				Name:     to.Ptr(name),
				Location: params.Location,
			}}, nil)

			return resp, errResp
		},
		GetDeleted: func(
			_ context.Context, name, _ string, _ *armkeyvault.VaultsClientGetDeletedOptions,
		) (resp azfake.Responder[armkeyvault.VaultsClientGetDeletedResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			vaultID, ok := f.deletedVaults[name]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}

			resp.SetResponse(http.StatusOK, armkeyvault.VaultsClientGetDeletedResponse{DeletedVault: armkeyvault.DeletedVault{
				Name:       to.Ptr(name),
				Properties: &armkeyvault.DeletedVaultProperties{VaultID: to.Ptr(vaultID)},
			}}, nil)

			return resp, errResp
		},
		BeginPurgeDeleted: func(
			_ context.Context, name, _ string, _ *armkeyvault.VaultsClientBeginPurgeDeletedOptions,
		) (resp azfake.PollerResponder[armkeyvault.VaultsClientPurgeDeletedResponse], errResp azfake.ErrorResponder) {
			f.mu.Lock()
			defer f.mu.Unlock()

			delete(f.deletedVaults, name)
			resp.SetTerminalResponse(http.StatusOK, armkeyvault.VaultsClientPurgeDeletedResponse{}, nil)

			return resp, errResp
		},
	}
}

// secret returns a stored secret from the vault with the given name.
func (f *fakeAzure) secret(vault, name string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.secrets[vault+".vault.azure.net"][name]

	return v, ok
}

// setEscrowedKey seeds a box's escrowed private key, testPrivateKey, in a
// vault.
func (f *fakeAzure) setEscrowedKey(vault string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	host := vault + ".vault.azure.net"
	if f.secrets[host] == nil {
		f.secrets[host] = map[string]string{}
	}

	f.secrets[host][sshPrivateKeySecretName] = testPrivateKey
}

func (f *fakeAzure) secretsServer() *secretsfake.Server {
	return &secretsfake.Server{
		SetSecret: func(
			ctx context.Context, name string, params azsecrets.SetSecretParameters, _ *azsecrets.SetSecretOptions,
		) (resp azfake.Responder[azsecrets.SetSecretResponse], errResp azfake.ErrorResponder) {
			host, _ := ctx.Value(vaultHostKey{}).(string)

			f.mu.Lock()
			defer f.mu.Unlock()

			if f.secrets[host] == nil {
				f.secrets[host] = map[string]string{}
			}

			f.secrets[host][name] = *params.Value
			resp.SetResponse(http.StatusOK, azsecrets.SetSecretResponse{Secret: azsecrets.Secret{Value: params.Value}}, nil)

			return resp, errResp
		},
		GetSecret: func(
			ctx context.Context, name, _ string, _ *azsecrets.GetSecretOptions,
		) (resp azfake.Responder[azsecrets.GetSecretResponse], errResp azfake.ErrorResponder) {
			host, _ := ctx.Value(vaultHostKey{}).(string)

			// The SDK fake's path pattern captures the trailing slash the
			// client sends when no version is given.
			name = strings.TrimSuffix(name, "/")

			f.mu.Lock()
			defer f.mu.Unlock()

			v, ok := f.secrets[host][name]
			if !ok {
				errResp.SetResponseError(http.StatusNotFound, "SecretNotFound")
				return resp, errResp
			}

			resp.SetResponse(http.StatusOK, azsecrets.GetSecretResponse{Secret: azsecrets.Secret{Value: to.Ptr(v)}}, nil)

			return resp, errResp
		},
	}
}

// vmSettings returns the box's VM's location and size.
func (f *fakeAzure) vmSettings(rg string) (location, size string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.vms[key(rg, resourceName)]
	if !ok {
		return "", ""
	}

	if v.vm.Location != nil {
		location = *v.vm.Location
	}

	if p := v.vm.Properties; p != nil && p.HardwareProfile != nil && p.HardwareProfile.VMSize != nil {
		size = string(*p.HardwareProfile.VMSize)
	}

	return location, size
}

// vmImageID returns the community gallery image the box's VM was created from.
func (f *fakeAzure) vmImageID(rg string) string {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.vms[key(rg, resourceName)]
	if !ok || v.vm.Properties == nil || v.vm.Properties.StorageProfile == nil ||
		v.vm.Properties.StorageProfile.ImageReference == nil ||
		v.vm.Properties.StorageProfile.ImageReference.CommunityGalleryImageID == nil {
		return ""
	}

	return *v.vm.Properties.StorageProfile.ImageReference.CommunityGalleryImageID
}

// osDiskDeleteOption returns what the box's VM was created to do with its OS
// disk when the VM is deleted.
func (f *fakeAzure) osDiskDeleteOption(rg string) armcompute.DiskDeleteOptionTypes {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.vms[key(rg, resourceName)]
	if !ok || v.vm.Properties == nil || v.vm.Properties.StorageProfile == nil ||
		v.vm.Properties.StorageProfile.OSDisk == nil || v.vm.Properties.StorageProfile.OSDisk.DeleteOption == nil {
		return ""
	}

	return *v.vm.Properties.StorageProfile.OSDisk.DeleteOption
}

// deleteVM removes the box's VM, as if deleted out of band.
func (f *fakeAzure) deleteVM(rg string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.vms, key(rg, resourceName))
}

// resourceGroupTags returns a stored group's tags as plain strings.
func (f *fakeAzure) resourceGroupTags(name string) map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := map[string]string{}

	if rg, ok := f.rgs[key(name)]; ok {
		for k, v := range rg.Tags {
			if v != nil {
				out[k] = *v
			}
		}
	}

	return out
}
