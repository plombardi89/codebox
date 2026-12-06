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
	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	st := req.Box
	rg := rgPrefix + "mybox"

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

	if power, ok := f.vm(rg, "codebox"); !ok || power != "running" {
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
	f.addVM(rg, "codebox", "deallocated")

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

	if power, _ := f.vm(rg, "codebox"); power != "running" {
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

// upBox creates a box through Up and returns its request.
func upBox(t *testing.T, p *azureProvider, name string) provider.Request {
	t.Helper()

	req := createRequest(name)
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
	req := upBox(t, p, "mybox")
	rg := req.Box.ProviderData[KeyResourceGroup]

	f.setPowerState(rg, "codebox", "deallocated")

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
	req := upBox(t, p, "mybox")
	rg := req.Box.ProviderData[KeyResourceGroup]

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	if _, ok := f.vm(rg, "codebox"); ok {
		t.Error("VM still exists")
	}

	if f.hasDisk(rg, "codebox_OsDisk_1") {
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

	upBox(t, p, "mybox")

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
	f.addVM(rg, "codebox", "deallocated")
	f.setSecret(kv, azureutil.SSHPrivateKeySecretName, testED25519PrivateKey(t))

	dataDir := t.TempDir()

	boxes, err := p.Discover(context.Background(), &Config{SubscriptionID: testSubscription}, dataDir)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	if len(boxes) != 1 || boxes[0].Name != "mybox" {
		t.Fatalf("Discover returned %+v, want only mybox", boxes)
	}

	if boxes[0].Status != state.StatusDown {
		t.Errorf("Status = %q, want down", boxes[0].Status)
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
