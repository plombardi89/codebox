package azure

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

const testPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n"

// Public keys for the box under test and for a same-named box elsewhere.
const (
	testPublicKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop test"
	otherPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJe6ccdGS8X7lFVtPId4+CblBuxSGMdHqMyKg3grtevT other"
)

// testKeyID is the key ID of testPublicKey.
var testKeyID = func() string {
	id, err := provider.KeyID(testPublicKey)
	if err != nil {
		panic(err)
	}

	return id
}()

// keyIDOf returns provider.KeyID for a known-good key.
func keyIDOf(t *testing.T, publicKey string) string {
	t.Helper()

	id, err := provider.KeyID(publicKey)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	return id
}

// groupTags returns the tags codebox gives the group of the box "mybox" with
// the key.
func groupTags(t *testing.T, publicKey string) map[string]*string {
	t.Helper()

	return boxTags("mybox", keyIDOf(t, publicKey))
}

// boxTags returns the tags codebox gives the group of the box called name,
// with the key ID keyID, created by the test's user.
func boxTags(name, keyID string) map[string]*string {
	tags := map[string]*string{tagUserID: to.Ptr(testObjectID)}

	for k, v := range provider.OwnerLabels(name, keyID) {
		tags[k] = to.Ptr(v)
	}

	return tags
}

// createRequest builds a request for creating a new box.
func createRequest(name string) provider.Request {
	return provider.Request{
		Box:           &state.Box{Name: name, Provider: Name},
		Config:        &Config{VMSize: DefaultVMSize, Location: DefaultLocation, SubscriptionID: testSubscription},
		SSHPublicKey:  testPublicKey,
		KeyID:         testKeyID,
		SSHPrivateKey: provider.NewSecret(testPrivateKey),
		UserData:      provider.NewSecret("#cloud-config\n"),
	}
}

func TestUp_CreatesBox(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := createRequest("devbox")
	req.Box.Network = state.NetworkTailscale
	req.Box.Profile = "python"

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	st := req.Box
	rg := "codebox-devbox"

	want := map[string]string{
		KeyResourceGroup:  rg,
		KeyVMName:         "codebox",
		KeySubscriptionID: testSubscription,
		KeyKeyVaultName:   keyVaultName(resourceGroupID(testSubscription, rg)),
	}

	for k, v := range want {
		if st.ProviderData[k] != v {
			t.Errorf("ProviderData[%q] = %q, want %q", k, st.ProviderData[k], v)
		}
	}

	if st.Status != state.StatusUp || st.IP == "" {
		t.Errorf("box = %+v, want up with an IP", st)
	}

	if power, ok := f.vm(rg); !ok || power != "running" {
		t.Errorf("VM present=%v power=%q, want running", ok, power)
	}

	if got := f.osDiskDeleteOption(rg); got != armcompute.DiskDeleteOptionTypesDelete {
		t.Errorf("OS disk DeleteOption = %q, want %q so the disk goes with the VM", got, armcompute.DiskDeleteOptionTypesDelete)
	}

	// Boxes start from a supported Fedora release, published in the Fedora
	// project's community gallery.
	const image = "Fedora-Cloud-45-x64"

	wantImageID := "/CommunityGalleries/Fedora-5e266ba4-2250-406d-adad-5d73860d958f/Images/" + image + "/Versions/latest"
	if got := f.vmImageID(rg); got != wantImageID || st.Image != image {
		t.Errorf("VM image = %q, recorded as %q; want %q, recorded as %q", got, st.Image, wantImageID, image)
	}

	if got, ok := f.secret(want[KeyKeyVaultName], sshPrivateKeySecretName); !ok || got != testPrivateKey {
		t.Errorf("escrowed private key = %q (present %v), want the request's key", got, ok)
	}

	nsg, ok := f.nsg(rg)
	if !ok {
		t.Fatal("NSG not created")
	}

	if len(nsg.Properties.SecurityRules) != 0 {
		t.Errorf("NSG has %d rules, want none (deny all inbound)", len(nsg.Properties.SecurityRules))
	}

	// Discovery rebuilds a box's local state from these tags on another
	// machine, so they must say how the box is reached. The key tag is what
	// lets a later create, and the Delete fallback, recognise the group as
	// this box's.
	wantTags := map[string]string{
		provider.LabelManaged: "true",
		provider.LabelBox:     "devbox",
		provider.LabelKey:     testKeyID,
		tagUserID:             testObjectID,
		tagNetwork:            state.NetworkTailscale,
		tagProfile:            "python",
	}

	if tags := f.resourceGroupTags(rg); !maps.Equal(tags, wantTags) {
		t.Errorf("tags = %v, want %v", tags, wantTags)
	}
}

// upBox creates the box "mybox" through Up and returns its request.
func upBox(t *testing.T, p *azureProvider) provider.Request {
	t.Helper()

	req := createRequest("mybox")
	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	return req
}

// TestUp_HonorsCancellation covers an 'up' canceled while it waits on an Azure
// call that never answers: it must return the cancellation, not hang. The
// cancellation comes once that call is reached, not after a fixed delay that
// a slow runner could use up before getting there.
func TestUp_HonorsCancellation(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f.blockOn("VirtualNetworksClient.BeginCreateOrUpdate")
	f.before("VirtualNetworksClient.BeginCreateOrUpdate", func() { go cancel() })

	if err := p.Up(ctx, createRequest("mybox")); !errors.Is(err, context.Canceled) {
		t.Fatalf("Up error = %v, want context.Canceled", err)
	}
}

// TestUp_SurvivesACancellationAtAnSDKFake covers a request canceled just as
// it reaches the SDK's fakes. Those hand the request to a goroutine and close
// its result channel when they return early on a canceled context, so the
// goroutine could then send on the closed channel and panic, taking the whole
// test binary down. The fakes' work for the request is identical every time,
// so repeating it makes that race all but certain to show.
func TestUp_SurvivesACancellationAtAnSDKFake(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)

	for range 50 {
		ctx, cancel := context.WithCancel(context.Background())
		f.before("ResourceSKUsClient.NewListPager", cancel)

		err := p.Up(ctx, createRequest("mybox"))

		cancel()

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Up error = %v, want context.Canceled", err)
		}
	}
}

// TestRoutingTransport_HidesCancellationFromTheFakes covers a cancellation
// that arrives while an SDK fake is handling a request. The fake must not see
// it, for the reason TestUp_SurvivesACancellationAtAnSDKFake gives, and its
// answer must still be returned.
func TestRoutingTransport_HidesCancellationFromTheFakes(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(
		context.WithValue(context.Background(), runtime.CtxAPINameKey{}, "VirtualMachinesClient.Get"))
	defer cancel()

	var sawCancellation bool

	rt := &routingTransport{f: newFakeAzure(), byClient: map[string]policy.Transporter{
		"VirtualMachinesClient": transporterFunc(func(req *http.Request) (*http.Response, error) {
			cancel()

			sawCancellation = req.Context().Err() != nil

			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
		}),
	}}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://management.azure.com/vm", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := rt.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if sawCancellation {
		t.Error("the fake saw the request's cancellation")
	}
}

type transporterFunc func(*http.Request) (*http.Response, error)

func (f transporterFunc) Do(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestStatus_MapsPowerState(t *testing.T) {
	t.Parallel()

	for power, want := range map[string]string{
		"running":     state.StatusUp,
		"deallocated": state.StatusDown,
		"stopped":     state.StatusDown,
		"starting":    state.StatusUnknown,
	} {
		t.Run(power, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			req := upBox(t, p)
			req.Box.IP = ""

			f.setPowerState(req.Box.ProviderData[KeyResourceGroup], power)

			if err := p.Status(context.Background(), req); err != nil {
				t.Fatalf("Status: %v", err)
			}

			if req.Box.Status != want {
				t.Errorf("Status = %q, want %q", req.Box.Status, want)
			}

			if (req.Box.IP != "") != (want == state.StatusUp) {
				t.Errorf("IP = %q; want one only for a running box", req.Box.IP)
			}
		})
	}
}

func TestDestroyVM_RemovesVMAndDisk(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	if _, ok := f.vm(rg); ok {
		t.Error("VM still exists")
	}

	if f.hasOSDisk(rg) {
		t.Error("OS disk still exists")
	}

	if !f.hasResourceGroup(rg) {
		t.Error("DestroyVM removed the resource group")
	}
}

func TestUp_PurgesItsOwnSoftDeletedVault(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg := rgPrefix + "mybox"
	kv := keyVaultName(resourceGroupID(testSubscription, rg))

	f.addDeletedVault(kv, armID(rg, "Microsoft.KeyVault/vaults", kv))

	upBox(t, p)

	if !f.hasVault(kv) {
		t.Error("vault was not recreated after purging the soft-deleted one")
	}
}

func TestUp_RefusesToPurgeAForeignVault(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg := rgPrefix + "mybox"
	kv := keyVaultName(resourceGroupID(testSubscription, rg))

	f.addDeletedVault(kv, "/subscriptions/other/resourceGroups/someone-else/providers/Microsoft.KeyVault/vaults/"+kv)

	if err := p.Up(context.Background(), createRequest("mybox")); err == nil {
		t.Fatal("Up purged a soft-deleted vault belonging to another resource group")
	}

	if f.called("VaultsClient.BeginPurgeDeleted") {
		t.Error("purge was attempted on a foreign vault")
	}
}

// TestDiscover_RecoversBoxes covers adopting boxes from another machine:
// discovery rebuilds each box's local state from its group's tags, its VM and
// its escrowed key, skipping groups that are not the caller's codeboxes. An
// adopted box must be reached the way it was created -- a tailnet box
// dialled on its public IP meets its firewall -- and rebuilt in its own
// region and size.
func TestDiscover_RecoversBoxes(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)

	public := boxTags("pubbox", testKeyID)
	public[tagNetwork] = to.Ptr(state.NetworkPublic)
	public[tagProfile] = to.Ptr("python")

	f.addResourceGroupIn(rgPrefix+"pubbox", "westeurope", public)
	f.addResourceGroup(rgPrefix+"tailbox", boxTags("tailbox", testKeyID))
	f.addResourceGroup("unrelated", nil)

	for _, rg := range []string{rgPrefix + "pubbox", rgPrefix + "tailbox"} {
		f.addVM(rg, "deallocated")
		f.setEscrowedKey(keyVaultName(resourceGroupID(testSubscription, rg)))
	}

	found, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	boxes := map[string]provider.DiscoveredBox{}
	for _, d := range found {
		boxes[d.Box.Name] = d
	}

	pub, ok := boxes["pubbox"]
	if !ok || len(boxes) != 2 {
		t.Fatalf("Discover returned %v, want pubbox and tailbox", slices.Sorted(maps.Keys(boxes)))
	}

	if pub.Box.Status != state.StatusDown || pub.PrivateKey.Reveal() != testPrivateKey || pub.KeyID != testKeyID {
		t.Errorf("pubbox status = %q, key recovered = %v, key ID %q; want down, the escrowed key and %q",
			pub.Box.Status, pub.PrivateKey.Reveal() == testPrivateKey, pub.KeyID, testKeyID)
	}

	if pub.Box.VMID == "" {
		t.Error("pubbox's VM identity was not recovered")
	}

	if pub.Box.Network != state.NetworkPublic || pub.Box.Profile != "python" {
		t.Errorf("pubbox network = %q, profile = %q, want public and python", pub.Box.Network, pub.Box.Profile)
	}

	if pd := pub.Box.ProviderData; pd[KeyLocation] != "westeurope" || pd[KeyVMSize] != DefaultVMSize {
		t.Errorf("pubbox location = %q, size = %q, want westeurope and %s", pd[KeyLocation], pd[KeyVMSize], DefaultVMSize)
	}

	// Boxes are created on the tailnet unless asked otherwise.
	if got := boxes["tailbox"].Box.Network; got != state.NetworkTailscale {
		t.Errorf("tailbox network = %q, want %q for a group without the tag", got, state.NetworkTailscale)
	}
}

// TestSync_KeepsTheChosenSSHRange covers a --no-tailscale box created with
// --ssh-allow-cidr and adopted on another machine. A rebuild admits the range
// the box was created for again, so discovery must recover it; without it,
// 'up --recreate' there would admit that machine's address instead, which may
// lock out the range that was chosen.
func TestSync_KeepsTheChosenSSHRange(t *testing.T) {
	t.Parallel()

	const cidr = "198.51.100.0/24"

	p, f := newTestProvider(t)
	req := createRequest("pubbox")
	req.Box.Network = state.NetworkPublic
	req.Box.SSHAllowCIDR = cidr
	req.AllowedSSHCIDRs = []string{cidr}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if got := f.resourceGroupTags(rgPrefix + "pubbox")[tagSSHAllowCIDR]; got != cidr {
		t.Errorf("%s tag = %q, want %q", tagSSHAllowCIDR, got, cidr)
	}

	found, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription})
	if err != nil || len(found) != 1 {
		t.Fatalf("Discover = (%d boxes, %v), want the box", len(found), err)
	}

	if got := found[0].Box.SSHAllowCIDR; got != cidr {
		t.Errorf("SSHAllowCIDR = %q, want %q", got, cidr)
	}
}

// TestDiscover_ReadsTheChosenSSHRangeWithCare covers the range tag as edited
// in the portal: it is a tag, not proof of a valid range, and applies only to
// a box reached on its public address.
func TestDiscover_ReadsTheChosenSSHRangeWithCare(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		network, tag, want string
	}{
		"a single address": {state.NetworkPublic, "203.0.113.7", "203.0.113.7/32"},
		"not a range":      {state.NetworkPublic, "my office", ""},
		"on a tailnet box": {state.NetworkTailscale, "198.51.100.0/24", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			rg := rgPrefix + "mybox"

			tags := groupTags(t, testPublicKey)
			tags[tagNetwork] = to.Ptr(tc.network)
			tags[tagSSHAllowCIDR] = to.Ptr(tc.tag)

			f.addResourceGroup(rg, tags)
			f.addVM(rg, "deallocated")
			f.setEscrowedKey(keyVaultName(resourceGroupID(testSubscription, rg)))

			found, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription})
			if err != nil || len(found) != 1 {
				t.Fatalf("Discover = (%d boxes, %v), want the box", len(found), err)
			}

			if got := found[0].Box.SSHAllowCIDR; got != tc.want {
				t.Errorf("SSHAllowCIDR = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDiscover_ReturnsPartialResults ensures one box's failure neither hides
// the boxes that were found nor goes unreported.
func TestDiscover_ReturnsPartialResults(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)

	for _, name := range []string{"good", "broken"} {
		rg := rgPrefix + name
		f.addResourceGroup(rg, boxTags(name, testKeyID))
		f.addVM(rg, "running")
	}

	goodRG := rgPrefix + "good"
	f.setEscrowedKey(keyVaultName(resourceGroupID(testSubscription, goodRG)))

	found, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription})
	if err == nil {
		t.Error("Discover reported no error although one box has no escrowed key")
	}

	if len(found) != 1 || found[0].Box.Name != "good" {
		t.Errorf("Discover returned %d boxes, want only the discoverable one", len(found))
	}
}

// TestDiscover_RefusesAGroupNotMarkedAsABoxs covers a group named and owned
// like a box's whose tags do not mark it as that box's: without its box name
// and key, every command on the adopted box would refuse its resources. It is
// reported, not adopted.
func TestDiscover_RefusesAGroupNotMarkedAsABoxs(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(tags map[string]*string){
		"no key":         func(tags map[string]*string) { delete(tags, provider.LabelKey) },
		"another box's":  func(tags map[string]*string) { tags[provider.LabelBox] = to.Ptr("other") },
		"no box's label": func(tags map[string]*string) { delete(tags, provider.LabelBox) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			rg := rgPrefix + "mybox"

			tags := groupTags(t, testPublicKey)
			change(tags)
			f.addResourceGroup(rg, tags)
			f.addVM(rg, "running")
			f.setEscrowedKey(keyVaultName(resourceGroupID(testSubscription, rg)))

			found, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription})
			if err == nil || !strings.Contains(err.Error(), rg) || len(found) != 0 {
				t.Errorf("Discover = (%d boxes, %v), want the group reported and not adopted", len(found), err)
			}
		})
	}
}

// TestUp_RecordsResourceGroupWhenVMCreationFails covers the most common
// first-run failure (quota, or a VM size the region does not offer). The
// group, network, public IP and vault already exist; without the group
// recorded, 'rm' could not clean any of it up.
func TestUp_RecordsResourceGroupWhenVMCreationFails(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.failOn("VirtualMachinesClient.BeginCreateOrUpdate", http.StatusConflict)

	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up succeeded despite VM creation failing")
	}

	for _, k := range []string{KeyResourceGroup, KeySubscriptionID, KeyKeyVaultName} {
		if req.Box.ProviderData[k] == "" {
			t.Errorf("ProviderData[%q] not recorded; the created resources are orphaned", k)
		}
	}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete after a failed create: %v", err)
	}

	if f.hasResourceGroup(rgPrefix + "mybox") {
		t.Error("resource group survived Delete")
	}
}

// TestUp_DoesNotCreateAVMWhenEscrowFails ensures the expensive resource is
// created last, so a Key Vault failure does not leave a running, billed VM
// for a box that never finished being created.
func TestUp_DoesNotCreateAVMWhenEscrowFails(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.failOn("Client.SetSecret", http.StatusForbidden)

	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up succeeded despite the key escrow failing")
	}

	if f.called("VirtualMachinesClient.BeginCreateOrUpdate") {
		t.Error("a VM was created although escrowing its key failed")
	}

	if req.Box.ProviderData[KeyResourceGroup] == "" {
		t.Error("resource group not recorded")
	}
}

// TestUp_RecordsVMOnceAccepted covers an interrupt or failure while waiting
// for the VM to provision, which takes minutes: the VM exists, so the next
// 'up' must resume it rather than try to create it again.
func TestUp_RecordsVMOnceAccepted(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.vmCreateFailsWhilePolling = true

	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up succeeded despite provisioning failing")
	}

	if req.Box.ProviderData[KeyVMName] != resourceName {
		t.Errorf("vm_name = %q, want %q recorded once the create was accepted",
			req.Box.ProviderData[KeyVMName], resourceName)
	}

	// Provisioning finishes in the background; the next 'up' resumes it.
	f.vmCreateFailsWhilePolling = false
	f.setPowerState(rgPrefix+"mybox", "running")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up after an interrupted create: %v", err)
	}

	if req.Box.Status != state.StatusUp {
		t.Errorf("Status = %q, want up", req.Box.Status)
	}
}

// TestDelete_RefusesAnUnownedGroup ensures the fallback never deletes a group
// merely because its name matches. A group that is provably not the box's
// is left alone without failing: a box that recorded no group created
// nothing.
func TestDelete_RefusesAnUnownedGroup(t *testing.T) {
	t.Parallel()

	anotherOwner := groupTags(t, testPublicKey)
	anotherOwner[tagUserID] = to.Ptr("someone-else")

	for name, tags := range map[string]map[string]*string{
		"another owner": anotherOwner,
		// The same user's box of the same name, on another machine.
		"another box's key": groupTags(t, otherPublicKey),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			rg := rgPrefix + "mybox"
			f.addResourceGroup(rg, tags)

			req := provider.Request{
				Box:    &state.Box{Name: "mybox", Provider: Name},
				Config: &Config{SubscriptionID: testSubscription},
				KeyID:  testKeyID,
			}

			if err := p.Delete(context.Background(), req); err != nil {
				t.Errorf("Delete: %v", err)
			}

			if !f.hasResourceGroup(rg) {
				t.Error("a resource group that is not provably the box's was deleted")
			}
		})
	}
}

// TestDelete_ChecksTheRecordedGroupIsTheBoxs covers a recorded group whose
// tags cannot be read: whose it is cannot be told, and Delete must not take
// it as the box's.
func TestDelete_ChecksTheRecordedGroupIsTheBoxs(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg := rgPrefix + "mybox"

	f.addResourceGroup(rg, groupTags(t, testPublicKey))
	f.failOn("ResourceGroupsClient.Get", http.StatusForbidden)

	req := provider.Request{
		Box: &state.Box{Name: "mybox", Provider: Name, ProviderData: map[string]string{
			KeyResourceGroup:  rg,
			KeySubscriptionID: testSubscription,
		}},
		Config: &Config{},
		KeyID:  testKeyID,
	}

	if err := p.Delete(context.Background(), req); err == nil {
		t.Error("Delete succeeded although the group could not be read")
	}

	if !f.hasResourceGroup(rg) {
		t.Error("the group was deleted")
	}
}

func TestDelete_NothingRecordedAndNothingThere(t *testing.T) {
	t.Parallel()

	p, _ := newTestProvider(t)

	req := provider.Request{
		Box:    &state.Box{Name: "mybox", Provider: Name},
		Config: &Config{SubscriptionID: testSubscription},
		KeyID:  testKeyID,
	}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete of a box with no cloud resources: %v", err)
	}
}

// TestDelete_RefusesAConflictingSubscription is the data-loss case: in the
// wrong subscription the group lookup 404s, and reporting success would let
// 'rm' remove the local state of a running box.
func TestDelete_RefusesAConflictingSubscription(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	req.Config = &Config{SubscriptionID: "00000000-0000-0000-0000-0000000000ff"}

	if err := p.Delete(context.Background(), req); err == nil {
		t.Fatal("Delete succeeded in a subscription the box does not live in")
	}

	if !f.hasResourceGroup(rgPrefix + "mybox") {
		t.Error("the resource group was deleted")
	}
}

// TestUp_RebuildKeepsRecordedSettings covers rebuilding a VM inside its
// existing group without repeating the flags it was created with: the
// region must not change, and the size must not silently revert -- unless a
// size is asked for, which is how a box is resized.
func TestUp_RebuildKeepsRecordedSettings(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := createRequest("mybox")
	req.Config = &Config{
		VMSize: "standard_d4ads_v6", VMSizeSet: true,
		Location: "westus2", LocationSet: true,
		SubscriptionID: testSubscription,
	}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	rg := req.Box.ProviderData[KeyResourceGroup]

	for _, rebuild := range []struct {
		cfg      *Config
		wantSize string
	}{
		{&Config{VMSize: DefaultVMSize, Location: DefaultLocation}, "standard_d4ads_v6"},
		{&Config{VMSize: "standard_d8ads_v6", VMSizeSet: true, Location: DefaultLocation}, "standard_d8ads_v6"},
	} {
		f.deleteVM(rg)

		req.Config = rebuild.cfg
		if err := p.Up(context.Background(), req); err != nil {
			t.Fatalf("rebuilding Up: %v", err)
		}

		if location, size := f.vmSettings(rg); location != "westus2" || size != rebuild.wantSize {
			t.Errorf("rebuilt VM location=%q size=%q, want westus2 and %s", location, size, rebuild.wantSize)
		}
	}
}

func TestUp_RefusesToMoveABox(t *testing.T) {
	t.Parallel()

	p, _ := newTestProvider(t)
	req := upBox(t, p)

	req.Config = &Config{VMSize: DefaultVMSize, Location: "eastus", LocationSet: true}

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up accepted a location different from the box's")
	}
}

// TestUp_ChecksTheVMSizeFirst covers a new box with a VM size Azure would
// refuse only once the VM is created, after every other resource of the
// box: the size is checked against the SKUs Azure offers the subscription in
// the region before anything is created. Sizes and regions are compared as
// Azure does, whatever their case, and a region's display name is its name.
func TestUp_ChecksTheVMSizeFirst(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		size, location string
		failListing    bool
		wantErr        string
	}{
		"a size in another case":          {size: "STANDARD_D4ADS_V6", location: DefaultLocation},
		"a region's display name":         {size: DefaultVMSize, location: "Canada Central"},
		"a size short of some zones":      {size: zoneRestrictedVMSize, location: DefaultLocation},
		"a size the region has":           {size: strings.ToLower(eastOnlyVMSize), location: "eastus"},
		"a size the region lacks":         {size: eastOnlyVMSize, location: DefaultLocation, wantErr: "is not offered"},
		"a size the subscription may not": {size: restrictedVMSize, location: DefaultLocation, wantErr: "subscription"},
		"a size Azure does not have":      {size: "standard_d2ads_v9", location: "eastus", wantErr: "is not offered"},
		"a SKU that is not a VM size":     {size: diskSKU, location: DefaultLocation, wantErr: "is not offered"},
		"a region Azure does not have":    {size: DefaultVMSize, location: "atlantis", wantErr: "no VM sizes"},
		"a region that is not a name":     {size: DefaultVMSize, location: "east'us", wantErr: "not an Azure region"},
		"the sizes cannot be listed": {
			size: DefaultVMSize, location: DefaultLocation, failListing: true, wantErr: "InjectedFailure",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)

			if tc.failListing {
				f.failOn("ResourceSKUsClient.NewListPager", http.StatusForbidden)
			}

			req := createRequest("mybox")
			req.Config = &Config{
				VMSize: tc.size, VMSizeSet: true, Location: tc.location, LocationSet: true, SubscriptionID: testSubscription,
			}

			err := p.Up(context.Background(), req)

			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Up: %v", err)
				}

				if _, size := f.vmSettings(rgPrefix + "mybox"); size != tc.size {
					t.Errorf("VM size = %q, want %q as given", size, tc.size)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Up error = %v, want one mentioning %q", err, tc.wantErr)
			}

			if f.writeCount() != 0 {
				t.Errorf("Up changed something in Azure before refusing the VM size: %v", f.callsSince(0))
			}
		})
	}
}

// TestCheckRebuild_RefusesWhatUpWould covers 'up --recreate' with settings
// the rebuild will refuse: the check runs before the VM is destroyed, so it
// must report exactly what Up would, and change nothing in Azure.
func TestCheckRebuild_RefusesWhatUpWould(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		cfg     provider.Config
		wantErr string
	}{
		"no flags":                  {cfg: nil},
		"a region not asked for":    {cfg: &Config{VMSize: DefaultVMSize, Location: "eastus"}},
		"the box's own region":      {cfg: &Config{Location: strings.ToUpper(DefaultLocation), LocationSet: true}},
		"a new size":                {cfg: &Config{VMSize: "standard_d8ads_v6", VMSizeSet: true}},
		"a size in another case":    {cfg: &Config{VMSize: "STANDARD_D8ADS_V6", VMSizeSet: true}},
		"a size short of a zone":    {cfg: &Config{VMSize: zoneRestrictedVMSize, VMSizeSet: true}},
		"another region":            {cfg: &Config{Location: "eastus", LocationSet: true}, wantErr: "cannot be moved"},
		"another subscription":      {cfg: &Config{SubscriptionID: "other"}, wantErr: "lives in subscription"},
		"an empty size":             {cfg: &Config{VMSizeSet: true}, wantErr: "--azure-vm-size must not be empty"},
		"another provider's config": {cfg: struct{}{}, wantErr: "unexpected config type"},
		"a size Azure does not have": {
			cfg: &Config{VMSize: "standard_d2adz_v6", VMSizeSet: true}, wantErr: `"standard_d2adz_v6" is not offered`,
		},
		"a size only another region has": {
			cfg: &Config{VMSize: strings.ToLower(eastOnlyVMSize), VMSizeSet: true}, wantErr: "is not offered in " +
				DefaultLocation,
		},
		"a size the subscription cannot use there": {
			cfg: &Config{VMSize: restrictedVMSize, VMSizeSet: true}, wantErr: "NotAvailableForSubscription",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			req := upBox(t, p)
			rg := req.Box.ProviderData[KeyResourceGroup]
			req.Config = tc.cfg

			writes := f.writeCount()

			checkErr := p.CheckRebuild(context.Background(), req)

			if f.writeCount() != writes {
				t.Error("CheckRebuild changed something in Azure")
			}

			if tc.wantErr == "" {
				if checkErr != nil {
					t.Fatalf("CheckRebuild: %v", checkErr)
				}

				f.deleteVM(rg)

				if err := p.Up(context.Background(), req); err != nil {
					t.Errorf("Up of what CheckRebuild accepted: %v", err)
				}

				return
			}

			if checkErr == nil || !strings.Contains(checkErr.Error(), tc.wantErr) {
				t.Fatalf("CheckRebuild error = %v, want one mentioning %q", checkErr, tc.wantErr)
			}

			f.deleteVM(rg)

			if upErr := p.Up(context.Background(), req); upErr == nil || upErr.Error() != checkErr.Error() {
				t.Errorf("Up error = %v, want CheckRebuild's %v", upErr, checkErr)
			}
		})
	}
}

// TestCheckRebuild_OfABoxWhoseGroupIsGone covers 'up --recreate' of a box
// none of whose resources exist, which creates the box afresh: what it is
// created with is checked all the same, as a new box's would be, and the
// box's record is left as it is.
func TestCheckRebuild_OfABoxWhoseGroupIsGone(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	f.deleteResourceGroup(req.Box.ProviderData[KeyResourceGroup])

	recorded := maps.Clone(req.Box.ProviderData)

	if err := p.CheckRebuild(context.Background(), req); err != nil {
		t.Errorf("CheckRebuild: %v", err)
	}

	req.Config = &Config{VMSize: "standard_d2ads_v9", VMSizeSet: true}

	if err := p.CheckRebuild(context.Background(), req); err == nil || !strings.Contains(err.Error(), "is not offered") {
		t.Errorf("CheckRebuild of a size Azure does not have = %v, want it refused", err)
	}

	if !maps.Equal(req.Box.ProviderData, recorded) {
		t.Errorf("CheckRebuild changed the box's record to %v, from %v", req.Box.ProviderData, recorded)
	}
}

// TestUp_SavesTheSubscriptionBeforeCreatingTheGroup covers a create in the
// subscription --azure-subscription-id names, not the one the environment
// does, killed outright once Azure has created the group, so that nothing
// is saved on the way out. A later 'rm' without the flag looks for the box's
// group in the subscription its state records: had none been recorded on
// disk by then, it would look in the environment's, find nothing, and forget
// a box whose VM bills on in the other.
func TestUp_SavesTheSubscriptionBeforeCreatingTheGroup(t *testing.T) {
	const envSubscription = "00000000-0000-0000-0000-0000000000ee"

	t.Setenv("AZURE_SUBSCRIPTION_ID", envSubscription)

	p, f := newTestProvider(t)
	req := createRequest("mybox")

	var saved, onDisk map[string]string

	req.Checkpoint = func() error {
		saved = maps.Clone(req.Box.ProviderData)
		return nil
	}

	f.before("ResourceGroupsClient.CreateOrUpdate", func() { onDisk = maps.Clone(saved) })

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if onDisk[KeySubscriptionID] != testSubscription || onDisk[KeyResourceGroup] != rgPrefix+"mybox" {
		t.Fatalf("saved when the group was created: %v, want the flag's subscription %s and the group",
			onDisk, testSubscription)
	}

	// 'rm' of the box as it was saved then, without the flag.
	killed := provider.Request{
		Box:    &state.Box{Name: "mybox", Provider: Name, ProviderData: onDisk},
		Config: &Config{},
		KeyID:  testKeyID,
	}

	if c, err := p.clientsFor(killed); err != nil || c.subID != testSubscription {
		t.Errorf("a later command's subscription = (%v, %v), want the box's %s, not the environment's",
			c, err, testSubscription)
	}

	if err := p.Delete(context.Background(), killed); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if f.hasResourceGroup(rgPrefix + "mybox") {
		t.Error("the box's group survived its deletion")
	}
}

// TestUp_RefusesAnotherBoxsResourceGroup covers a box created under a name a
// box on another machine already uses: the create must not overwrite that
// box's tags, firewall rule and escrowed key, nor record its group, which
// would let 'rm' here delete the other box entirely.
func TestUp_RefusesAnotherBoxsResourceGroup(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg := rgPrefix + "mybox"
	f.addResourceGroup(rg, groupTags(t, otherPublicKey))

	req := createRequest("mybox")

	err := p.Up(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "codebox sync") {
		t.Fatalf("Up error = %v, want a refusal pointing at 'codebox sync'", err)
	}

	if got := req.Box.ProviderData[KeyResourceGroup]; got != "" {
		t.Errorf("resource_group = %q recorded; 'rm' would delete the other box's group", got)
	}

	if f.called("ResourceGroupsClient.CreateOrUpdate") || f.called("VirtualMachinesClient.BeginCreateOrUpdate") {
		t.Error("the other box's resources were written to")
	}

	if tags := f.resourceGroupTags(rg); tags[provider.LabelKey] != keyIDOf(t, otherPublicKey) {
		t.Errorf("the other box's group tags were changed: %v", tags)
	}

	// Nothing was recorded, so 'rm' must not reach the other box's group --
	// and, since this box created nothing, need not fail either.
	if err := p.Delete(context.Background(), req); err != nil {
		t.Errorf("Delete of a box that created nothing: %v", err)
	}

	if !f.hasResourceGroup(rg) {
		t.Error("the other box's group was deleted")
	}
}

// TestUp_ResumesItsOwnUnrecordedGroup covers a create whose state was never
// saved, such as after a forced exit: the group carries this box's key, so
// the next 'up' carries on with it.
func TestUp_ResumesItsOwnUnrecordedGroup(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.addResourceGroupIn(rgPrefix+"mybox", "westus2", groupTags(t, testPublicKey))

	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	// The group's region wins over the default: Azure refuses resources in
	// a region other than their group's.
	if location, _ := f.vmSettings(rgPrefix + "mybox"); location != "westus2" {
		t.Errorf("VM location = %q, want the group's westus2", location)
	}

	if got := req.Box.ProviderData[KeyLocation]; got != "westus2" {
		t.Errorf("recorded location = %q, want westus2", got)
	}
}

func TestUp_RefusesToMoveAnExistingGroup(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.addResourceGroupIn(rgPrefix+"mybox", "westus2", groupTags(t, testPublicKey))

	req := createRequest("mybox")
	req.Config = &Config{VMSize: DefaultVMSize, Location: "eastus", LocationSet: true, SubscriptionID: testSubscription}

	if err := p.Up(context.Background(), req); err == nil || !strings.Contains(err.Error(), "cannot be moved") {
		t.Errorf("Up error = %v, want a refusal to move the box", err)
	}
}

// TestUp_DoesNotRecordARegionTheGroupWasNotCreatedIn covers a refused group
// create: recording the region anyway would have every later attempt to fix
// it refused as a move.
func TestUp_DoesNotRecordARegionTheGroupWasNotCreatedIn(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.failOn("ResourceGroupsClient.CreateOrUpdate", http.StatusConflict)

	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up succeeded although the group could not be created")
	}

	if got := req.Box.ProviderData[KeyLocation]; got != "" {
		t.Errorf("location = %q recorded for a group that was never created", got)
	}

	if req.Box.ProviderData[KeyResourceGroup] == "" {
		t.Error("resource group not recorded; a partial create could not be cleaned up")
	}

	if f.called("VirtualMachinesClient.BeginCreateOrUpdate") {
		t.Error("a VM was created after an earlier step failed")
	}
}

// TestUp_ReportsAFailedProvisioning covers a VM that Azure accepted but could
// not provision: with no power state it reads as still settling, and 'up'
// must report the cause rather than wait out the full timeout.
func TestUp_ReportsAFailedProvisioning(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	p.timing.powerDeadline = time.Hour

	req := upBox(t, p)
	f.setProvisioningFailed(req.Box.ProviderData[KeyResourceGroup])

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := p.Up(ctx, provider.Request{Box: req.Box, Config: req.Config, KeyID: req.KeyID})
	if err == nil || !strings.Contains(err.Error(), "failed to provision") ||
		!strings.Contains(err.Error(), "Allocation failed") {
		t.Fatalf("Up error = %v, want the provisioning failure and its cause", err)
	}
}

// TestUp_RetriesAStartThatFailedBefore covers a failed start of a deallocated
// VM, which leaves a failed provisioning state beside a good power state:
// that VM must be started again, not reported as needing --recreate, which
// would destroy its disk.
func TestUp_RetriesAStartThatFailedBefore(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	f.setPowerState(rg, "deallocated")
	f.setStartFailed(rg)

	if err := p.Up(context.Background(), provider.Request{Box: req.Box, Config: req.Config, KeyID: req.KeyID}); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if power, _ := f.vm(rg); power != "running" {
		t.Errorf("power state = %q, want the VM started", power)
	}
}

func TestDown_DeallocatesTheVM(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)

	if err := p.Down(context.Background(), req); err != nil {
		t.Fatalf("Down: %v", err)
	}

	if power, _ := f.vm(req.Box.ProviderData[KeyResourceGroup]); power != "deallocated" {
		t.Errorf("power state = %q, want deallocated: a stopped but allocated VM is still billed", power)
	}

	if req.Box.Status != state.StatusDown {
		t.Errorf("Status = %q, want down", req.Box.Status)
	}
}

func TestDown_SurfacesAPIErrors(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)

	f.failOn("VirtualMachinesClient.BeginDeallocate", http.StatusForbidden)

	if err := p.Down(context.Background(), req); err == nil {
		t.Fatal("Down succeeded although deallocation was refused")
	}

	if req.Box.Status == state.StatusDown {
		t.Error("the box was recorded as stopped although it is still running")
	}
}

// TestUp_WaitsForATransientPowerState covers 'up' shortly after 'down': the
// VM is still deallocating, and must be waited for and then started rather
// than reported as an error.
func TestUp_WaitsForATransientPowerState(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	f.setTransientPowerState(rg, "deallocating", "deallocated", 2)

	if err := p.Up(context.Background(), provider.Request{Box: req.Box, Config: req.Config, KeyID: req.KeyID}); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if power, _ := f.vm(rg); power != "running" {
		t.Errorf("power state = %q, want the VM started once it settled", power)
	}
}

func TestUp_GivesUpOnAPowerStateThatNeverSettles(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	p.timing.powerDeadline = 20 * time.Millisecond

	req := upBox(t, p)
	f.setPowerState(req.Box.ProviderData[KeyResourceGroup], "starting")

	err := p.Up(context.Background(), provider.Request{Box: req.Box, Config: req.Config, KeyID: req.KeyID})
	if err == nil || !strings.Contains(err.Error(), "did not reach a stable power state") {
		t.Errorf("Up error = %v, want a timeout waiting for the power state", err)
	}
}
