package azure

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/azureutil"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

const testPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n"

// createRequest builds a request for creating a new box.
func createRequest(name string) provider.Request {
	return provider.Request{
		Box:           &state.Box{Name: name, Provider: Name},
		Config:        &Config{VMSize: DefaultVMSize, Location: DefaultLocation, SubscriptionID: testSubscription},
		SSHPublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGVzdGtleQ test",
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
	f.setSecret(kv, azureutil.SSHPrivateKeySecretName, privateKey)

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
	f.setSecret(azureutil.KeyVaultName(azureutil.ResourceGroupID(testSubscription, goodRG)),
		azureutil.SSHPrivateKeySecretName, testED25519PrivateKey(t))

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

	f.addResourceGroup(rg, map[string]*string{
		"codebox-managed": to.Ptr("true"),
		"codebox-user-id": to.Ptr(testObjectID),
	})

	req := provider.Request{
		Box:    &state.Box{Name: "mybox", Provider: Name},
		Config: &Config{SubscriptionID: testSubscription},
	}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if f.hasResourceGroup(rg) {
		t.Error("the box's resource group survived Delete")
	}
}

// TestDelete_RefusesAnUnownedGroup ensures the fallback never deletes a group
// merely because its name matches.
func TestDelete_RefusesAnUnownedGroup(t *testing.T) {
	t.Parallel()

	for name, tags := range map[string]map[string]*string{
		"untagged":      nil,
		"another owner": {"codebox-managed": to.Ptr("true"), "codebox-user-id": to.Ptr("someone-else")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			rg := rgPrefix + "mybox"
			f.addResourceGroup(rg, tags)

			req := provider.Request{
				Box:    &state.Box{Name: "mybox", Provider: Name},
				Config: &Config{SubscriptionID: testSubscription},
			}

			if err := p.Delete(context.Background(), req); err == nil {
				t.Fatal("Delete accepted a group it cannot prove is the box's")
			}

			if !f.hasResourceGroup(rg) {
				t.Error("an unowned resource group was deleted")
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
			f.setSecret(azureutil.KeyVaultName(azureutil.ResourceGroupID(testSubscription, rg)),
				azureutil.SSHPrivateKeySecretName, testED25519PrivateKey(t))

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
