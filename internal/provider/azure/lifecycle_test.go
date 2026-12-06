package azure

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/azureutil"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

const testPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n"

// Public keys for the box under test and for a same-named box elsewhere.
const (
	testPublicKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop test"
	otherPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJe6ccdGS8X7lFVtPId4+CblBuxSGMdHqMyKg3grtevT other"
)

// keyIDOf returns provider.KeyID for a known-good key.
func keyIDOf(t *testing.T, publicKey string) string {
	t.Helper()

	id, err := provider.KeyID(publicKey)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	return id
}

// groupTags returns the tags codebox gives the group of the box with the key.
func groupTags(t *testing.T, publicKey string) map[string]*string {
	t.Helper()

	return map[string]*string{
		tagManaged: to.Ptr("true"),
		tagUserID:  to.Ptr(testObjectID),
		tagKey:     to.Ptr(keyIDOf(t, publicKey)),
	}
}

// createRequest builds a request for creating a new box.
func createRequest(name string) provider.Request {
	return provider.Request{
		Box:           &state.Box{Name: name, Provider: Name},
		Config:        &Config{VMSize: DefaultVMSize, Location: DefaultLocation, SubscriptionID: testSubscription},
		SSHPublicKey:  testPublicKey,
		SSHPrivateKey: provider.NewSecret(testPrivateKey),
		UserData:      provider.NewSecret("#cloud-config\n"),
	}
}

func TestUp_CreatesBox(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := createRequest("devbox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	st := req.Box
	rg := "codebox-devbox"

	want := map[string]string{
		KeyResourceGroup:  rg,
		KeyVMName:         "codebox",
		KeySubscriptionID: testSubscription,
		KeyKeyVaultName:   azureutil.KeyVaultName(azureutil.ResourceGroupID(testSubscription, rg)),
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

	if got, ok := f.secret(want[KeyKeyVaultName], azureutil.SSHPrivateKeySecretName); !ok || got != testPrivateKey {
		t.Errorf("escrowed private key = %q (present %v), want the request's key", got, ok)
	}

	nsg, ok := f.nsg(rg)
	if !ok {
		t.Fatal("NSG not created")
	}

	if len(nsg.Properties.SecurityRules) != 0 {
		t.Errorf("NSG has %d rules, want none (deny all inbound)", len(nsg.Properties.SecurityRules))
	}
}

func TestUp_StartsDeallocatedVM(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg := rgPrefix + "mybox"

	f.addResourceGroup(rg, nil)
	f.addVM(rg, "deallocated")

	req := createRequest("mybox")
	req.Box.ProviderData = map[string]string{
		KeyResourceGroup:  rg,
		KeyVMName:         "codebox",
		KeySubscriptionID: testSubscription,
	}

	// The public IP is created alongside the VM; seed it so resume can read it.
	if _, err := p.createPublicIP(context.Background(), testSubscription, jwtCredential{}, rg, DefaultLocation); err != nil {
		t.Fatalf("seeding public IP: %v", err)
	}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if power, _ := f.vm(rg); power != "running" {
		t.Errorf("power state = %q, want running", power)
	}

	if f.called("VirtualMachinesClient.BeginCreateOrUpdate") {
		t.Error("resume recreated the VM")
	}
}

func TestDelete_RemovesResourceGroup(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if f.hasResourceGroup(rgPrefix + "mybox") {
		t.Error("resource group still exists after Delete")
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

func TestUp_SurfacesAPIErrors(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.failOn("ResourceGroupsClient.CreateOrUpdate", http.StatusForbidden)

	if err := p.Up(context.Background(), createRequest("mybox")); err == nil {
		t.Fatal("Up succeeded despite the API rejecting the resource group")
	}

	if f.called("VirtualMachinesClient.BeginCreateOrUpdate") {
		t.Error("a VM was created after an earlier step failed")
	}
}

func TestUp_HonoursCancellation(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.blockOn("VirtualNetworksClient.BeginCreateOrUpdate")

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	if err := p.Up(ctx, createRequest("mybox")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Up error = %v, want context.DeadlineExceeded", err)
	}
}

func TestStatus_MapsPowerState(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	f.setPowerState(rg, "deallocated")

	if err := p.Status(context.Background(), req); err != nil {
		t.Fatalf("Status: %v", err)
	}

	if req.Box.Status != state.StatusDown {
		t.Errorf("Status = %q, want down", req.Box.Status)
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
	kv := azureutil.KeyVaultName(azureutil.ResourceGroupID(testSubscription, rg))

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
	kv := azureutil.KeyVaultName(azureutil.ResourceGroupID(testSubscription, rg))

	f.addDeletedVault(kv, "/subscriptions/other/resourceGroups/someone-else/providers/Microsoft.KeyVault/vaults/"+kv)

	if err := p.Up(context.Background(), createRequest("mybox")); err == nil {
		t.Fatal("Up purged a soft-deleted vault belonging to another resource group")
	}

	if f.called("VaultsClient.BeginPurgeDeleted") {
		t.Error("purge was attempted on a foreign vault")
	}
}

func TestDiscover_RecoversBoxAndKey(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg := rgPrefix + "mybox"
	kv := azureutil.KeyVaultName(azureutil.ResourceGroupID(testSubscription, rg))

	f.addResourceGroup(rg, map[string]*string{
		"codebox-managed": to.Ptr("true"),
		"codebox-user-id": to.Ptr(testObjectID),
	})
	f.addResourceGroup("unrelated", nil)
	f.addVM(rg, "deallocated")

	privateKey := testED25519PrivateKey(t)
	f.setEscrowedKey(kv, privateKey)

	found, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	if len(found) != 1 || found[0].Box.Name != "mybox" {
		t.Fatalf("Discover returned %+v, want only mybox", found)
	}

	if found[0].Box.Status != state.StatusDown {
		t.Errorf("Status = %q, want down", found[0].Box.Status)
	}

	if found[0].PrivateKey.Reveal() != privateKey {
		t.Error("discovered private key does not match the escrowed one")
	}
}

// TestDiscover_ReturnsPartialResults ensures one box's failure neither hides
// the boxes that were found nor goes unreported.
func TestDiscover_ReturnsPartialResults(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	tags := map[string]*string{
		"codebox-managed": to.Ptr("true"),
		"codebox-user-id": to.Ptr(testObjectID),
	}

	for _, name := range []string{"good", "broken"} {
		rg := rgPrefix + name
		f.addResourceGroup(rg, tags)
		f.addVM(rg, "running")
	}

	goodRG := rgPrefix + "good"
	f.setEscrowedKey(azureutil.KeyVaultName(azureutil.ResourceGroupID(testSubscription, goodRG)), testED25519PrivateKey(t))

	found, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription})
	if err == nil {
		t.Error("Discover reported no error although one box has no escrowed key")
	}

	if len(found) != 1 || found[0].Box.Name != "good" {
		t.Errorf("Discover returned %d boxes, want only the discoverable one", len(found))
	}
}

// testED25519PrivateKey returns a PEM-encoded OpenSSH private key.
func testED25519PrivateKey(t *testing.T) string {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshaling key: %v", err)
	}

	return string(pem.EncodeToMemory(block))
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
// created last: a Key Vault failure used to leave a running, billed VM for a
// box that never finished being created.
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

	if req.Box.ProviderData[KeyVMName] != boxVMName {
		t.Errorf("vm_name = %q, want %q recorded once the create was accepted",
			req.Box.ProviderData[KeyVMName], boxVMName)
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

// TestDelete_FallsBackToTheConventionalGroup covers a box whose state was
// never saved after creation began -- a forced exit, for example.
func TestDelete_FallsBackToTheConventionalGroup(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg := rgPrefix + "mybox"

	f.addResourceGroup(rg, groupTags(t, testPublicKey))

	req := provider.Request{
		Box:          &state.Box{Name: "mybox", Provider: Name},
		Config:       &Config{SubscriptionID: testSubscription},
		SSHPublicKey: testPublicKey,
	}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if f.hasResourceGroup(rg) {
		t.Error("the box's resource group survived Delete")
	}
}

// TestDelete_RefusesAnUnownedGroup ensures the fallback never deletes a group
// merely because its name matches. A group that is provably not the box's
// is left alone without failing: a box that recorded no group created
// nothing. Only a group whose ownership cannot be told is an error.
func TestDelete_RefusesAnUnownedGroup(t *testing.T) {
	t.Parallel()

	anotherOwner := groupTags(t, testPublicKey)
	anotherOwner[tagUserID] = to.Ptr("someone-else")

	noKey := groupTags(t, testPublicKey)
	delete(noKey, tagKey)

	for name, tc := range map[string]struct {
		tags      map[string]*string
		publicKey string
		wantErr   bool
	}{
		"untagged":      {nil, testPublicKey, false},
		"another owner": {anotherOwner, testPublicKey, false},
		// The same user's box of the same name, on another machine.
		"another box's key": {groupTags(t, otherPublicKey), testPublicKey, false},
		"no key tag":        {noKey, testPublicKey, false},
		"no key to compare": {groupTags(t, testPublicKey), "", true},
		"unparseable key":   {groupTags(t, testPublicKey), "not a key", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			rg := rgPrefix + "mybox"
			f.addResourceGroup(rg, tc.tags)

			req := provider.Request{
				Box:          &state.Box{Name: "mybox", Provider: Name},
				Config:       &Config{SubscriptionID: testSubscription},
				SSHPublicKey: tc.publicKey,
			}

			if err := p.Delete(context.Background(), req); (err != nil) != tc.wantErr {
				t.Errorf("Delete error = %v, want error %v", err, tc.wantErr)
			}

			if !f.hasResourceGroup(rg) {
				t.Error("a resource group that is not provably the box's was deleted")
			}
		})
	}
}

func TestDelete_NothingRecordedAndNothingThere(t *testing.T) {
	t.Parallel()

	p, _ := newTestProvider(t)

	req := provider.Request{
		Box:    &state.Box{Name: "mybox", Provider: Name},
		Config: &Config{SubscriptionID: testSubscription},
	}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete of a box with no cloud resources: %v", err)
	}
}

// TestDelete_RefusesAConflictingSubscription is the data-loss case: with the
// flag overriding the recorded subscription, the group lookup 404'd, Delete
// reported success and 'rm' removed the local state of a running box.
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

// TestUp_StartsAStoppedVM covers a VM stopped from the guest or with
// 'az vm stop'. "stopped" was treated as transient, so 'up' waited out its
// full timeout and then failed.
func TestUp_StartsAStoppedVM(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	f.setPowerState(rg, "stopped")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if power, _ := f.vm(rg); power != "running" {
		t.Errorf("power state = %q, want running", power)
	}
}

func TestStatus_StoppedIsDown(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)

	f.setPowerState(req.Box.ProviderData[KeyResourceGroup], "stopped")

	if err := p.Status(context.Background(), req); err != nil {
		t.Fatalf("Status: %v", err)
	}

	if req.Box.Status != state.StatusDown {
		t.Errorf("Status = %q, want down", req.Box.Status)
	}
}

// TestUp_RebuildKeepsRecordedSettings covers rebuilding a VM inside its
// existing group without repeating the flags it was created with: the
// region must not change, and the size must not silently revert.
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
	f.deleteVM(rg)

	req.Config = &Config{VMSize: DefaultVMSize, Location: DefaultLocation}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("rebuilding Up: %v", err)
	}

	location, size := f.vmSettings(rg)
	if location != "westus2" || size != "standard_d4ads_v6" {
		t.Errorf("rebuilt VM location=%q size=%q, want westus2 and standard_d4ads_v6", location, size)
	}
}

func TestUp_ExplicitSizeChangesARebuiltVM(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	f.deleteVM(rg)

	req.Config = &Config{VMSize: "standard_d8ads_v6", VMSizeSet: true, Location: DefaultLocation}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if _, size := f.vmSettings(rg); size != "standard_d8ads_v6" {
		t.Errorf("rebuilt VM size = %q, want the explicitly requested one", size)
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

// TestUp_ResumeOfAMissingVMAsksForACreate is the Azure form of the same case.
func TestUp_ResumeOfAMissingVMAsksForACreate(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg := req.Box.ProviderData[KeyResourceGroup]

	f.deleteVM(rg)

	resume := provider.Request{Box: req.Box, Config: req.Config}

	if err := p.Up(context.Background(), resume); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Fatalf("Up error = %v, want ErrNeedsCreate", err)
	}

	if _, ok := f.vm(rg); ok {
		t.Error("a VM was created without a create request")
	}
}

// TestUp_TagsHowTheBoxIsReached ensures a box adopted on another machine can
// be reached: discovery rebuilds local state from these tags, and without the
// network mode a tailnet box was dialled on its firewalled public IP.
func TestUp_TagsHowTheBoxIsReached(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := createRequest("mybox")
	req.Box.Network = state.NetworkTailscale
	req.Box.Profile = "python"

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	tags := f.resourceGroupTags(rgPrefix + "mybox")
	if tags[tagNetwork] != state.NetworkTailscale || tags[tagProfile] != "python" {
		t.Errorf("tags = %v, want the network mode and profile recorded", tags)
	}
}

func TestDiscover_RestoresHowTheBoxIsReached(t *testing.T) {
	t.Parallel()

	for _, network := range []string{state.NetworkTailscale, state.NetworkPublic} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			rg := rgPrefix + "mybox"

			f.addResourceGroup(rg, map[string]*string{
				tagManaged: to.Ptr("true"),
				tagUserID:  to.Ptr(testObjectID),
				tagNetwork: to.Ptr(network),
				tagProfile: to.Ptr("python"),
			})
			f.addVM(rg, "deallocated")
			f.setEscrowedKey(azureutil.KeyVaultName(azureutil.ResourceGroupID(testSubscription, rg)), testED25519PrivateKey(t))

			found, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription})
			if err != nil || len(found) != 1 {
				t.Fatalf("Discover = (%d boxes, %v), want one", len(found), err)
			}

			if box := found[0].Box; box.Network != network || box.Profile != "python" {
				t.Errorf("network = %q, profile = %q, want %q and python", box.Network, box.Profile, network)
			}
		})
	}
}

// TestUp_RefusesAnotherBoxsResourceGroup covers a box created under a name a
// box on another machine already uses: the create overwrote that box's tags,
// firewall rule and escrowed key, and recorded its group, so 'rm' here then
// deleted the other box entirely.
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

	if tags := f.resourceGroupTags(rg); tags[tagKey] != keyIDOf(t, otherPublicKey) {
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

// TestUp_TagsTheGroupWithTheBoxsKey is what lets a later create, and the
// Delete fallback, recognise the group as this box's.
func TestUp_TagsTheGroupWithTheBoxsKey(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)

	if tags := f.resourceGroupTags(req.Box.ProviderData[KeyResourceGroup]); tags[tagKey] != keyIDOf(t, testPublicKey) {
		t.Errorf("tags = %v, want codebox-key set to the box's key", tags)
	}
}

// TestUp_DoesNotRecordARegionTheGroupWasNotCreatedIn covers a refused group
// create: the region was recorded anyway, and every later attempt to fix it
// was refused as a move.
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
}

// TestUp_ReportsAFailedProvisioning covers a VM that Azure accepted but could
// not provision: with no power state it read as still settling, and every
// 'up' waited out the full timeout before failing without the cause.
func TestUp_ReportsAFailedProvisioning(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	p.timing.powerDeadline = time.Hour

	req := upBox(t, p)
	f.setProvisioningFailed(req.Box.ProviderData[KeyResourceGroup])

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := p.Up(ctx, provider.Request{Box: req.Box, Config: req.Config})
	if err == nil || !strings.Contains(err.Error(), "failed to provision") ||
		!strings.Contains(err.Error(), "Allocation failed") {
		t.Fatalf("Up error = %v, want the provisioning failure and its cause", err)
	}
}

// TestDiscover_RecordsRegionAndSize covers rebuilding an adopted box: without
// them, 'up --recreate' fell back to the defaults -- another size, and a
// region its group is not in.
func TestDiscover_RecordsRegionAndSize(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg := rgPrefix + "mybox"

	f.addResourceGroupIn(rg, "westeurope", groupTags(t, testPublicKey))
	f.addVM(rg, "deallocated")
	f.setEscrowedKey(azureutil.KeyVaultName(azureutil.ResourceGroupID(testSubscription, rg)), testED25519PrivateKey(t))

	found, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription})
	if err != nil || len(found) != 1 {
		t.Fatalf("Discover = (%d boxes, %v), want one", len(found), err)
	}

	pd := found[0].Box.ProviderData
	if pd[KeyLocation] != "westeurope" || pd[KeyVMSize] != DefaultVMSize {
		t.Errorf("location = %q, size = %q, want westeurope and %s", pd[KeyLocation], pd[KeyVMSize], DefaultVMSize)
	}

	if got := found[0].Box.SSHPort; got != state.DefaultSSHPort {
		t.Errorf("SSHPort = %d, want %d", got, state.DefaultSSHPort)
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

	if err := p.Up(context.Background(), provider.Request{Box: req.Box, Config: req.Config}); err != nil {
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

// TestDown_VMAlreadyGone covers a VM deleted out of band: there is nothing
// to stop, which is not an error.
func TestDown_VMAlreadyGone(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	f.deleteVM(req.Box.ProviderData[KeyResourceGroup])

	if err := p.Down(context.Background(), req); err != nil {
		t.Fatalf("Down: %v", err)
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

	if err := p.Up(context.Background(), provider.Request{Box: req.Box, Config: req.Config}); err != nil {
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

	err := p.Up(context.Background(), provider.Request{Box: req.Box, Config: req.Config})
	if err == nil || !strings.Contains(err.Error(), "did not reach a stable power state") {
		t.Errorf("Up error = %v, want a timeout waiting for the power state", err)
	}
}
