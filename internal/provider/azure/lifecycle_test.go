package azure

import (
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"

	"github.com/plombardi89/codebox/internal/provider"
)

// The names codebox gives a box's resource group, and its VM: fresh ones,
// each time it creates them.
var (
	groupNamePattern = regexp.MustCompile(`^codebox-mybox-[0-9a-f]{12}$`)
	vmNamePattern    = regexp.MustCompile(`^codebox-[0-9a-f]{12}$`)
)

// defaultConfig is the configuration of a box created with the defaults.
func defaultConfig() *Config {
	return &Config{VMSize: DefaultVMSize, Location: DefaultLocation, SubscriptionID: testSubscription}
}

// ownTags returns the tags of a resource of the box name's, created with no
// profile and no settings.
func ownTags(name string) map[string]string {
	return provider.Labels(name, "", Name, nil)
}

// createRequest builds a request for creating a new box.
func createRequest(name string) provider.Request {
	return provider.Request{
		Box:    &provider.Box{Name: name, Provider: Name},
		Config: defaultConfig(),
		Create: &provider.CreateInputs{AuthKey: provider.NewSecret("test-key")},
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

// found returns the request p makes of the box "mybox" as Find finds it,
// with cfg, creating the box's VM if create.
func found(t *testing.T, p *azureProvider, cfg *Config, create bool) provider.Request {
	t.Helper()

	box, err := p.Find(context.Background(), defaultConfig(), "mybox")
	if err != nil || box == nil {
		t.Fatalf("Find(mybox) = %v, %v", box, err)
	}

	req := provider.Request{Box: box, Config: cfg}
	if create {
		req.Create = createRequest(box.Name).Create
	}

	return req
}

// where returns the names of box's resource group and VM.
func where(box *provider.Box) (rg, vmName string) {
	return box.Resources[KeyResourceGroup], box.Resources[KeyVMName]
}

func TestUp_CreatesBox(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := createRequest("devbox")
	req.Box.Profile = "python"

	var steps []string

	req.Progress = func(label string) { steps = append(steps, label) }

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if !slices.Equal(steps, []string{"Creating resource group", "Creating network", "Creating virtual machine"}) {
		t.Errorf("unexpected creation steps: %q", steps)
	}

	box := req.Box
	rg, vmName := where(box)

	if !regexp.MustCompile(`^codebox-devbox-[0-9a-f]{12}$`).MatchString(rg) || !vmNamePattern.MatchString(vmName) {
		t.Errorf("resource group %q, VM %q; want fresh names for the box", rg, vmName)
	}

	for k, v := range map[string]string{
		KeySubscriptionID: testSubscription,
		KeyLocation:       DefaultLocation,
		KeyVMSize:         DefaultVMSize,
	} {
		if box.Resources[k] != v {
			t.Errorf("Resources[%q] = %q, want %q", k, box.Resources[k], v)
		}
	}

	vm := f.model(t, rg, vmName)

	if box.Status != provider.StatusUp || box.VMID == "" || box.VMID != vmIDOf(&vm) {
		t.Errorf("box status %q, VMID %q; want up, with the VM's", box.Status, box.VMID)
	}

	if power, _ := f.vm(rg, vmName); power != "running" {
		t.Errorf("VM power state = %q, want running", power)
	}

	if got := *vm.Properties.StorageProfile.OSDisk.DeleteOption; got != armcompute.DiskDeleteOptionTypesDelete {
		t.Errorf("OS disk DeleteOption = %q, want %q so the disk goes with the VM", got, armcompute.DiskDeleteOptionTypesDelete)
	}

	// Azure would otherwise give the disk the image's size, which a box's
	// setup all but fills.
	if got := vm.Properties.StorageProfile.OSDisk.DiskSizeGB; got == nil || *got != 64 {
		t.Errorf("OS disk size = %v GiB, want 64", got)
	}

	// Boxes start from a supported Fedora release, published in the Fedora
	// project's community gallery.
	const image = "Fedora-Cloud-45-x64"

	wantImageID := "/CommunityGalleries/Fedora-5e266ba4-2250-406d-adad-5d73860d958f/Images/" + image + "/Versions/latest"
	if got := deref(vm.Properties.StorageProfile.ImageReference.CommunityGalleryImageID); got != wantImageID ||
		box.Image != image {
		t.Errorf("VM image = %q, recorded as %q; want %q, recorded as %q", got, box.Image, wantImageID, image)
	}

	// Every resource says what the box is, and what it was created with.
	want := provider.Labels("devbox", "python", Name, map[string]string{tagVMSize: DefaultVMSize})

	if tags := f.resourceGroupTags(rg); !maps.Equal(tags, want) {
		t.Errorf("group tags = %v, want %v", tags, want)
	}

	if tags := tagsOf(vm.Tags); !maps.Equal(tags, want) {
		t.Errorf("VM tags = %v, want %v", tags, want)
	}

	for _, kind := range []string{kindVNet, kindPublicIP, kindNIC} {
		if tags := f.networkTags(t, rg, kind); !maps.Equal(tags, want) {
			t.Errorf("%s tags = %v, want %v", kind, tags, want)
		}
	}

	// A group the create made has nothing in it but what the create puts
	// there, which it need not look for.
	for _, get := range []string{"VirtualNetworksClient.Get", "PublicIPAddressesClient.Get", "InterfacesClient.Get"} {
		if f.called(get) {
			t.Errorf("Up called %s in the group it created", get)
		}
	}
}

// TestUp_PassesTheCloudInitDocumentAsCustomData: the document holds the
// credentials the box joins the tailnet with. Custom data is given to the VM
// on its first boot alone; user data Azure serves to the guest for as long
// as the VM exists.
func TestUp_PassesTheCloudInitDocumentAsCustomData(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := createRequest("mybox")
	req.Create.Packages = []string{"python3"}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	vm := f.model(t, req.Box.Resources[KeyResourceGroup], req.Box.Resources[KeyVMName])
	os := vm.Properties.OSProfile

	data, err := base64.StdEncoding.DecodeString(deref(os.CustomData))
	if err != nil || !strings.HasPrefix(string(data), "#cloud-config\n") ||
		!strings.Contains(string(data), req.Create.AuthKey.Reveal()) || !strings.Contains(string(data), "'python3'") {
		t.Errorf("want cloud-init with the join key and profile packages in custom data (decode error: %v)", err)
	}

	if vm.Properties.UserData != nil {
		t.Error("the document was given as user data too")
	}

	// The VM is created with a key, which Azure requires; nothing logs in
	// with it.
	keys := os.LinuxConfiguration.SSH.PublicKeys
	if deref(os.AdminUsername) != "dev" || !*os.LinuxConfiguration.DisablePasswordAuthentication || len(keys) != 1 ||
		deref(keys[0].Path) != "/home/dev/.ssh/authorized_keys" || !strings.HasPrefix(deref(keys[0].KeyData), "ssh-ed25519 ") {
		t.Errorf("OS profile admin %q, keys %v; want dev, with one key and no password", deref(os.AdminUsername), keys)
	}
}

// TestUp_GivesEachCreateFreshNames: a rebuilt VM, and a box created again,
// get names of their own, so that an operation on what Find found, by its
// name, never acts on what was made since.
func TestUp_GivesEachCreateFreshNames(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, first := where(upBox(t, p).Box)

	if err := p.DestroyVM(context.Background(), found(t, p, defaultConfig(), false)); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	req := found(t, p, defaultConfig(), true)
	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if _, second := where(req.Box); !vmNamePattern.MatchString(second) || second == first {
		t.Errorf("rebuilt VM is %q, want a fresh name, not %q", second, first)
	}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	again := upBox(t, p)
	if got, _ := where(again.Box); !groupNamePattern.MatchString(got) || got == rg {
		t.Errorf("the box created again is in group %q, want a fresh one, not %q", got, rg)
	}

	if groups := f.groupNames(); len(groups) != 1 {
		t.Errorf("groups = %v, want the box's alone", groups)
	}
}

// TestUp_SkipsAGroupNameThatIsTaken covers a resource group name already
// taken by someone else's group when the box's is created. Azure creates a
// group by creating or updating it: creating the box's would replace that
// group's tags, and have 'codebox rm' delete it. The name is passed over for
// another.
func TestUp_SkipsAGroupNameThatIsTaken(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.groupNamesTaken = groupNameAttempts - 1

	req := upBox(t, p)
	rg, _ := where(req.Box)

	groups := f.groupNames()
	if len(groups) != groupNameAttempts || !groupNamePattern.MatchString(rg) {
		t.Fatalf("groups = %v, box's %q; want the others' and a fresh one for the box", groups, rg)
	}

	for _, g := range groups {
		if g != rg && !maps.Equal(f.resourceGroupTags(g), map[string]string{"owner": "someone"}) {
			t.Errorf("group %s, someone else's, has tags %v", g, f.resourceGroupTags(g))
		}
	}

	t.Run("every name tried is taken", func(t *testing.T) {
		t.Parallel()

		p, f := newTestProvider(t)
		f.groupNamesTaken = groupNameAttempts

		req := createRequest("mybox")

		if err := p.Up(context.Background(), req); err == nil || !strings.Contains(err.Error(), "run the command again") {
			t.Errorf("Up = %v, want it to give up", err)
		}

		if f.writeCount() != 0 || req.Box.Resources[KeyResourceGroup] != "" {
			t.Errorf("Up wrote %d times, and recorded group %q", f.writeCount(), req.Box.Resources[KeyResourceGroup])
		}
	})
}

// TestUp_NeverRecreatesAGroupDeletedSinceItWasFound covers a box whose
// resource group was deleted after Find found it, as by 'codebox rm' on
// another machine. Up does not create the group again under its name, nor
// ask for a create that would: it says to look for the box again, which
// finds it gone, and creates it afresh.
func TestUp_NeverRecreatesAGroupDeletedSinceItWasFound(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	upBox(t, p)

	req := found(t, p, defaultConfig(), true)
	rg, _ := where(req.Box)

	f.deleteResourceGroup(rg)

	writes := f.writeCount()

	for _, inputs := range []*provider.CreateInputs{req.Create, nil} {
		req.Create = inputs

		if err := p.Up(context.Background(), req); err == nil || !strings.Contains(err.Error(), "was deleted since") ||
			!strings.Contains(err.Error(), "run the command again") {
			t.Errorf("Up = %v, want it to say the group is gone, and to run the command again", err)
		}
	}

	if f.writeCount() != writes || f.hasResourceGroup(rg) {
		t.Fatal("Up changed something in Azure, or created the group again")
	}

	if b, err := p.Find(context.Background(), defaultConfig(), "mybox"); b != nil || err != nil {
		t.Fatalf("Find = %v, %v; want nothing", b, err)
	}

	if again, _ := where(upBox(t, p).Box); again == rg {
		t.Errorf("the box was created again in group %s", rg)
	}
}

// TestUp_CreatesTheVMOnlyUnderAFreeName covers a VM made under the name
// chosen for the box's, just before the box's is created: Azure creates a VM
// by creating or updating it, so the box's is created only if no VM has the
// name (If-None-Match), and the one that has it is left as it is.
func TestUp_CreatesTheVMOnlyUnderAFreeName(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.vmNameTaken = true

	req := createRequest("mybox")
	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up succeeded over another's VM")
	}

	rg, _ := where(req.Box)

	vms := f.vmsIn(rg)
	if len(vms) != 1 || req.Box.Resources[KeyVMName] != "" {
		t.Fatalf("VMs %v, VM recorded %q; want someone else's alone, and none recorded", vms,
			req.Box.Resources[KeyVMName])
	}

	if vm := f.model(t, rg, vms[0]); !maps.Equal(tagsOf(vm.Tags), map[string]string{"owner": "someone"}) ||
		vm.Properties.StorageProfile != nil {
		t.Errorf("someone else's VM was changed: %+v", vm)
	}

	// The box is incomplete, and finished by the next 'up'.
	again := found(t, p, defaultConfig(), true)
	if err := p.Up(context.Background(), again); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if vms := f.vmsIn(rg); len(vms) != 2 {
		t.Errorf("VMs = %v, want someone else's, and the box's", vms)
	}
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

// TestDestroyVM_RemovesVMAndDisk: the VM's OS disk goes with it, as the VM
// was created to have it go (see TestUp_CreatesBox), and no disk is deleted
// by its name, which another disk may have since.
func TestDestroyVM_RemovesVMAndDisk(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg, vmName := where(req.Box)
	calls := f.callCount()

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	if _, ok := f.vm(rg, vmName); ok {
		t.Error("VM still exists")
	}

	if f.hasOSDisk(rg, vmName) {
		t.Error("OS disk still exists")
	}

	for _, call := range f.callsSince(calls) {
		if strings.HasPrefix(call, "DisksClient.") {
			t.Errorf("DestroyVM called %s", call)
		}
	}

	if !f.hasResourceGroup(rg) {
		t.Error("DestroyVM removed the resource group")
	}

	if req.Box.Resources[KeyVMName] != "" || req.Box.VMID != "" || req.Box.Status != provider.StatusIncomplete {
		t.Errorf("box = %+v after DestroyVM, want it incomplete, with no VM", req.Box)
	}
}

// TestDestroyVM_RetagsTheGroup covers 'up --recreate' with another size and
// profile: the box's resource group, which survives the VM, is tagged with
// them before the VM is destroyed -- with a PATCH of its tags, which keeps
// those someone else gave it -- so that a rebuild cut short once the VM is
// gone is finished with them.
func TestDestroyVM_RetagsTheGroup(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, _ := where(upBox(t, p).Box)

	tags := f.resourceGroupTags(rg)
	tags["cost-center"] = "42"
	f.setGroupTags(rg, tags)

	req := found(t, p, &Config{VMSize: "Standard_D8ads_v6", VMSizeSet: true}, false)
	req.Box.Profile = "go"

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	want := provider.Labels("mybox", "go", Name, map[string]string{tagVMSize: "Standard_D8ads_v6", "cost-center": "42"})
	if got := f.resourceGroupTags(rg); !maps.Equal(got, want) || !f.called("ResourceGroupsClient.Update") {
		t.Errorf("group tags = %v, want %v, by an update", got, want)
	}

	// Cut short here, the rebuild is finished as it was asked for.
	finish := found(t, p, defaultConfig(), true)
	if b := finish.Box; b.Profile != "go" || b.Resources[KeyVMSize] != "Standard_D8ads_v6" {
		t.Errorf("Find = %+v once the VM is gone, want profile go and size Standard_D8ads_v6", b)
	}

	if err := p.Up(context.Background(), finish); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if _, size := f.vmSettings(t, finish.Box); size != "Standard_D8ads_v6" {
		t.Errorf("rebuilt VM size = %q, want Standard_D8ads_v6", size)
	}
}

// TestUp_RecordsResourceGroupWhenVMCreationFails covers the most common
// first-run failure (quota, or a VM size the region does not offer). The
// group, network and public IP already exist: the box says so, Find finds it
// incomplete, and 'rm' deletes all of it.
func TestUp_RecordsResourceGroupWhenVMCreationFails(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.failOn("VirtualMachinesClient.BeginCreateOrUpdate", http.StatusConflict)

	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up succeeded despite VM creation failing")
	}

	for _, k := range []string{KeyResourceGroup, KeySubscriptionID, KeyLocation, KeyVMSize} {
		if req.Box.Resources[k] == "" {
			t.Errorf("Resources[%q] not recorded", k)
		}
	}

	again := found(t, p, defaultConfig(), false)
	if again.Box.Status != provider.StatusIncomplete {
		t.Errorf("Find reports the box %q, want incomplete", again.Box.Status)
	}

	if err := p.Delete(context.Background(), again); err != nil {
		t.Fatalf("Delete after a failed create: %v", err)
	}

	if groups := f.groupNames(); len(groups) != 0 || len(again.Box.Resources) != 0 {
		t.Errorf("groups %v, box's resources %v after Delete; want neither", groups, again.Box.Resources)
	}
}

// TestUp_RecordsVMOnceAccepted covers an interrupt or failure while waiting
// for the VM to provision, which takes minutes: the VM exists, so the next
// 'up' must resume it rather than create another.
func TestUp_RecordsVMOnceAccepted(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.vmCreateFailsWhilePolling = true

	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up succeeded despite provisioning failing")
	}

	rg, vmName := where(req.Box)
	if !vmNamePattern.MatchString(vmName) {
		t.Errorf("vm_name = %q, want it recorded once the create was accepted", vmName)
	}

	// Provisioning finishes in the background; the next 'up' resumes it.
	f.vmCreateFailsWhilePolling = false
	f.setPowerState(rg, vmName, "running")

	again := found(t, p, defaultConfig(), true)
	if err := p.Up(context.Background(), again); err != nil {
		t.Fatalf("Up after an interrupted create: %v", err)
	}

	if vms := f.vmsIn(rg); again.Box.Status != provider.StatusUp || len(vms) != 1 {
		t.Errorf("Status = %q, VMs %v; want the one VM up", again.Box.Status, vms)
	}
}

// TestDelete_RefusesAGroupNoLongerTheBoxs ensures a group found as the box's
// is deleted only if its tags still say it is: one retagged since, by hand or
// by an earlier codebox, is someone else's to delete.
func TestDelete_RefusesAGroupNoLongerTheBoxs(t *testing.T) {
	t.Parallel()

	for name, tags := range map[string]map[string]string{
		"another box's":        ownTags("other"),
		"untagged":             nil,
		"an earlier codebox's": {provider.LabelManaged: "true", provider.LabelBox: "mybox", "codebox-key": "0123"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			req := upBox(t, p)
			rg, _ := where(req.Box)

			f.setGroupTags(rg, tags)

			if err := p.Delete(context.Background(), req); !errors.Is(err, provider.ErrNotOwned) {
				t.Errorf("Delete = %v, want ErrNotOwned", err)
			}

			if !f.hasResourceGroup(rg) {
				t.Error("a resource group that is not the box's was deleted")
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
	rg := rgPrefix + "mybox-0123456789ab"

	f.addResourceGroup(rg, ownTags("mybox"))
	f.failOn("ResourceGroupsClient.Get", http.StatusForbidden)

	req := provider.Request{
		Box: &provider.Box{Name: "mybox", Provider: Name, Resources: map[string]string{
			KeyResourceGroup:  rg,
			KeySubscriptionID: testSubscription,
		}},
		Config: &Config{},
	}

	if err := p.Delete(context.Background(), req); err == nil {
		t.Error("Delete succeeded although the group could not be read")
	}

	if !f.hasResourceGroup(rg) {
		t.Error("the group was deleted")
	}
}

// TestDelete_WarnsOfWhatElseItDeletes covers what 'codebox rm' says before
// the user confirms it: Delete deletes the box's resource group with
// everything in it, a VM someone else put there among them, and the warning
// names the group. A box with no group has nothing to warn of.
func TestDelete_WarnsOfWhatElseItDeletes(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, _ := where(upBox(t, p).Box)

	warner, ok := provider.Provider(p).(provider.DeleteWarner)
	if !ok {
		t.Fatal("the provider does not warn of what Delete deletes")
	}

	req := found(t, p, defaultConfig(), false)

	want := "Its resource group " + rg + " is deleted with everything in it, whether codebox made it or not."
	if got := warner.DeleteWarning(req.Box); got != want {
		t.Errorf("DeleteWarning = %q, want %q", got, want)
	}

	f.addVM(rg, "someone-elses", "running", map[string]string{"owner": "someone"})

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if f.hasResourceGroup(rg) || len(f.vmsIn(rg)) != 0 {
		t.Errorf("Delete left the group, or what was in it: %v", f.vmsIn(rg))
	}

	for _, box := range []*provider.Box{req.Box, {Name: "mybox", Provider: Name}} {
		if got := warner.DeleteWarning(box); got != "" {
			t.Errorf("DeleteWarning of a box with no group (%v) = %q, want none", box.Resources, got)
		}
	}
}

func TestBackgroundDelete(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg, vm := where(req.Box)
	f.deferGroupDelete = true
	req.BackgroundDelete = true

	if err := p.Delete(t.Context(), req); err != nil {
		t.Fatal(err)
	}

	if req.Box.Status != provider.StatusDeleting || req.Box.Resources[KeyResourceGroup] != rg || !f.hasResourceGroup(rg) {
		t.Fatal("reported completion before Azure finished deleting the group")
	}

	writes := f.writeCount()

	// A second machine can observe the operation at either stage: before or
	// after Azure has removed the VM, but while the network still exists.
	for range 2 {
		boxes, err := p.List(t.Context(), defaultConfig())
		if err != nil || len(boxes) != 1 || boxes[0].Status != provider.StatusDeleting {
			t.Fatalf("listing a deleting box: %v, %v", boxes, err)
		}

		f.deleteVM(rg, vm)
	}

	retry := found(t, p, defaultConfig(), false)
	if retry.Box.Status != provider.StatusDeleting {
		t.Fatalf("Find returned %q", retry.Box.Status)
	}

	retry.BackgroundDelete = true
	if err := p.Delete(t.Context(), retry); err != nil {
		t.Fatal(err)
	}

	// The request was prepared before deletion. Every operation must still
	// check the group rather than creating or starting a VM in it.
	for _, op := range []func(context.Context, provider.Request) error{p.Up, p.CheckRebuild, p.DestroyVM, p.Down} {
		if err := op(t.Context(), req); err == nil || !strings.Contains(err.Error(), "being deleted") {
			t.Errorf("expected deletion refusal, got %v", err)
		}
	}

	retry.BackgroundDelete = false
	retry.Progress = func(string) { f.deleteResourceGroup(rg) }

	if err := p.Delete(t.Context(), retry); err != nil || len(retry.Box.Resources) != 0 || retry.Box.Status == provider.StatusDeleting {
		t.Fatalf("waiting for existing deletion: %v, status %q", err, retry.Box.Status)
	}

	if f.writeCount() != writes {
		t.Fatal("changed resources or submitted another deletion while the group was being deleted")
	}
}

func TestBackgroundDelete_Refused(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	req.BackgroundDelete = true

	f.failOn("ResourceGroupsClient.BeginDelete", http.StatusForbidden)

	if err := p.Delete(t.Context(), req); err == nil || req.Box.Status == provider.StatusDeleting || len(req.Box.Resources) == 0 {
		t.Errorf("rejected request reported as accepted: %v, status %q", err, req.Box.Status)
	}
}

func TestBackgroundDelete_FailedWaitAndRetry(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	rg, _ := where(req.Box)
	f.deferGroupDelete = true
	req.BackgroundDelete = true

	if err := p.Delete(t.Context(), req); err != nil {
		t.Fatal(err)
	}

	req.BackgroundDelete = false
	req.Progress = func(string) {
		f.mu.Lock()
		defer f.mu.Unlock()

		*f.rgs[key(rg)].Properties.ProvisioningState = "Failed"
	}

	if err := p.Delete(t.Context(), req); err == nil || !strings.Contains(err.Error(), "activity log") {
		t.Fatalf("expected failure and recovery guidance, got %v", err)
	}

	boxes, err := p.List(t.Context(), defaultConfig())
	if err != nil || len(boxes) != 1 || boxes[0].Status != provider.StatusFailed {
		t.Fatalf("failed group was not reported: %v, %v", boxes, err)
	}

	// Start a new command with the same resources but a fresh SDK transport:
	// the fake caches the first command's unpolled DELETE response by URL.
	f.deferGroupDelete = false
	p.clientOptions.Transport = f.transport()
	retry := found(t, p, defaultConfig(), false)

	if err := p.Delete(t.Context(), retry); err != nil || f.hasResourceGroup(rg) {
		t.Fatalf("retrying failed deletion: %v", err)
	}
}

func TestBackgroundDelete_CanceledWait(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)
	f.deferGroupDelete = true
	req.BackgroundDelete = true

	if err := p.Delete(t.Context(), req); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	req.BackgroundDelete = false
	req.Progress = func(string) { cancel() }

	if err := p.Delete(ctx, req); !errors.Is(err, context.Canceled) || len(req.Box.Resources) == 0 {
		t.Errorf("interrupted deletion wait: %v", err)
	}
}

func TestDelete_NothingRecordedAndNothingThere(t *testing.T) {
	t.Parallel()

	p, _ := newTestProvider(t)

	req := provider.Request{
		Box:    &provider.Box{Name: "mybox", Provider: Name},
		Config: &Config{SubscriptionID: testSubscription},
	}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete of a box with no cloud resources: %v", err)
	}
}

// TestDelete_RefusesAConflictingSubscription is the data-loss case: in the
// wrong subscription the group lookup 404s, and reporting success would tell
// 'rm' the box is gone while its VM runs on.
func TestDelete_RefusesAConflictingSubscription(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	upBox(t, p)

	req := found(t, p, &Config{SubscriptionID: "00000000-0000-0000-0000-0000000000ff"}, false)

	if err := p.Delete(context.Background(), req); err == nil {
		t.Fatal("Delete succeeded in a subscription the box does not live in")
	}

	if rg, _ := where(req.Box); !f.hasResourceGroup(rg) {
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

	for _, rebuild := range []struct {
		cfg      *Config
		wantSize string
	}{
		{&Config{VMSize: DefaultVMSize, Location: DefaultLocation}, "standard_d4ads_v6"},
		{&Config{VMSize: "standard_d8ads_v6", VMSizeSet: true, Location: DefaultLocation}, "standard_d8ads_v6"},
	} {
		f.deleteVM(where(req.Box))

		req = found(t, p, rebuild.cfg, true)
		want := []provider.Detail{
			{Label: "Region", Value: "westus2"},
			{Label: "Size", Value: rebuild.wantSize},
			{Label: "Disk", Value: "64 GiB"},
		}

		if details := rebuild.cfg.CreationDetails(req.Box); !slices.Equal(details, want) {
			t.Errorf("rebuild description %v, want %v", details, want)
		}

		if err := p.Up(context.Background(), req); err != nil {
			t.Fatalf("rebuilding Up: %v", err)
		}

		if location, size := f.vmSettings(t, req.Box); location != "westus2" || size != rebuild.wantSize {
			t.Errorf("rebuilt VM location=%q size=%q, want westus2 and %s", location, size, rebuild.wantSize)
		}
	}
}

func TestUp_RefusesToMoveABox(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	req := upBox(t, p)

	f.deleteVM(where(req.Box))

	req = found(t, p, &Config{VMSize: DefaultVMSize, Location: "eastus", LocationSet: true}, true)

	if err := p.Up(context.Background(), req); err == nil || !strings.Contains(err.Error(), "cannot be moved") {
		t.Fatalf("Up = %v, want a refusal to move the box", err)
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

				if _, size := f.vmSettings(t, req.Box); size != tc.size {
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
		cfg      provider.Config
		packages []string
		wantErr  string
	}{
		"oversized cloud-init":      {packages: []string{strings.Repeat("a", 64<<10)}, wantErr: "exceeds"},
		"no flags":                  {cfg: nil},
		"a region not asked for":    {cfg: &Config{VMSize: DefaultVMSize, Location: "eastus"}},
		"the box's own region":      {cfg: &Config{Location: strings.ToUpper(DefaultLocation), LocationSet: true}},
		"a new size":                {cfg: &Config{VMSize: "standard_d8ads_v6", VMSizeSet: true}},
		"a size in another case":    {cfg: &Config{VMSize: "STANDARD_D8ADS_V6", VMSizeSet: true}},
		"a size short of a zone":    {cfg: &Config{VMSize: zoneRestrictedVMSize, VMSizeSet: true}},
		"another region":            {cfg: &Config{Location: "eastus", LocationSet: true}, wantErr: "cannot be moved"},
		"another subscription":      {cfg: &Config{SubscriptionID: "other"}, wantErr: "different subscription"},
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
		"another image": {cfg: &Config{Image: olderImage, ImageSet: true}},
		"an image the gallery does not have": {
			cfg: &Config{Image: "Fedora-Cloud-99-x64", ImageSet: true}, wantErr: "is not in the Fedora project's",
		},
		"a size the image cannot boot": {
			cfg: &Config{VMSize: armVMSize, VMSizeSet: true}, wantErr: "same architecture",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			upBox(t, p)

			req := found(t, p, defaultConfig(), true)
			req.Config = tc.cfg
			req.Create.Packages = tc.packages

			writes := f.writeCount()

			checkErr := p.CheckRebuild(context.Background(), req)

			if f.writeCount() != writes {
				t.Error("CheckRebuild changed something in Azure")
			}

			f.deleteVM(where(req.Box))

			upErr := p.Up(context.Background(), req)

			if tc.wantErr == "" {
				if checkErr != nil || upErr != nil {
					t.Fatalf("CheckRebuild: %v; Up of what it accepted: %v", checkErr, upErr)
				}

				return
			}

			if checkErr == nil || !strings.Contains(checkErr.Error(), tc.wantErr) {
				t.Fatalf("CheckRebuild error = %v, want one mentioning %q", checkErr, tc.wantErr)
			}

			if upErr == nil || upErr.Error() != checkErr.Error() {
				t.Errorf("Up error = %v, want CheckRebuild's %v", upErr, checkErr)
			}
		})
	}
}

// TestCheckRebuild_OfABoxWhoseGroupIsGone covers 'up --recreate' of a box
// whose resource group was deleted since it was found: the rebuild would not
// create the group again, so CheckRebuild refuses it as Up would, saying to
// look for the box again, and leaves the box as it was found.
func TestCheckRebuild_OfABoxWhoseGroupIsGone(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	upBox(t, p)

	req := found(t, p, defaultConfig(), true)
	f.deleteResourceGroup(req.Box.Resources[KeyResourceGroup])

	was := maps.Clone(req.Box.Resources)

	checkErr := p.CheckRebuild(context.Background(), req)
	if checkErr == nil || !strings.Contains(checkErr.Error(), "run the command again") {
		t.Errorf("CheckRebuild = %v, want it to say to run the command again", checkErr)
	}

	if !maps.Equal(req.Box.Resources, was) {
		t.Errorf("CheckRebuild changed the box to %v, from %v", req.Box.Resources, was)
	}

	if err := p.Up(context.Background(), req); err == nil || checkErr == nil || err.Error() != checkErr.Error() {
		t.Errorf("Up = %v, want CheckRebuild's %v", err, checkErr)
	}
}

// TestUp_FinishesAnIncompleteBoxInItsGroupsRegion covers a box whose create
// was cut short once its resource group existed: the next 'up' finds the
// group, and creates the VM in it, in its region rather than the default:
// Azure refuses resources in a region other than their group's.
func TestUp_FinishesAnIncompleteBoxInItsGroupsRegion(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg := rgPrefix + "mybox-0123456789ab"
	f.addResourceGroupIn(rg, "westus2", ownTags("mybox"))

	req := found(t, p, defaultConfig(), true)
	if req.Box.Status != provider.StatusIncomplete {
		t.Errorf("Find reports the box %q, want incomplete", req.Box.Status)
	}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if got, _ := where(req.Box); got != rg {
		t.Errorf("the VM was created in group %q, want the box's %s", got, rg)
	}

	if location, _ := f.vmSettings(t, req.Box); location != "westus2" || req.Box.Resources[KeyLocation] != "westus2" {
		t.Errorf("VM location = %q, recorded %q; want the group's westus2", location, req.Box.Resources[KeyLocation])
	}
}

func TestUp_RefusesToMoveAnExistingGroup(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.addResourceGroupIn(rgPrefix+"mybox-0123456789ab", "westus2", ownTags("mybox"))

	req := found(t, p, &Config{VMSize: DefaultVMSize, Location: "eastus", LocationSet: true}, true)

	if err := p.Up(context.Background(), req); err == nil || !strings.Contains(err.Error(), "cannot be moved") {
		t.Errorf("Up error = %v, want a refusal to move the box", err)
	}
}

// TestUp_DoesNotRecordARegionTheGroupWasNotCreatedIn covers a refused group
// create: nothing of the box exists, and nothing is recorded, so that a
// later attempt to fix it is not refused as a move.
func TestUp_DoesNotRecordARegionTheGroupWasNotCreatedIn(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.failOn("ResourceGroupsClient.CreateOrUpdate", http.StatusConflict)

	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up succeeded although the group could not be created")
	}

	if got := req.Box.Resources; got[KeyLocation] != "" || got[KeyResourceGroup] != "" {
		t.Errorf("Resources = %v recorded for a group that was never created", got)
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

	f.setProvisioningFailed(where(upBox(t, p).Box))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := p.Up(ctx, found(t, p, defaultConfig(), false))
	if err == nil || !strings.Contains(err.Error(), "failed to provision") ||
		!strings.Contains(err.Error(), "Allocation failed") || !strings.Contains(err.Error(), "add --recreate") {
		t.Fatalf("Up error = %v, want the provisioning failure, its cause, and to add --recreate", err)
	}
}

// TestUp_RetriesAStartThatFailedBefore covers a failed start of a deallocated
// VM, which leaves a failed provisioning state beside a good power state:
// that VM must be started again, not reported as needing --recreate, which
// would destroy its disk.
func TestUp_RetriesAStartThatFailedBefore(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, vmName := where(upBox(t, p).Box)

	f.setPowerState(rg, vmName, "deallocated")
	f.setStartFailed(rg, vmName)

	if err := p.Up(context.Background(), found(t, p, defaultConfig(), false)); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if power, _ := f.vm(rg, vmName); power != "running" {
		t.Errorf("power state = %q, want the VM started", power)
	}
}

// TestUp_AVMDeletedAsItIsResumed covers a VM deleted between Find and 'up'
// starting it: the box has no VM, and 'up' asks for a create.
func TestUp_AVMDeletedAsItIsResumed(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	upBox(t, p)

	req := found(t, p, defaultConfig(), false)
	rg, vmName := where(req.Box)

	f.before("VirtualMachinesClient.InstanceView", func() { f.deleteVM(rg, vmName) })

	if err := p.Up(context.Background(), req); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Fatalf("Up = %v, want ErrNeedsCreate", err)
	}

	if req.Box.Resources[KeyVMName] != "" || req.Box.VMID != "" {
		t.Errorf("box = %+v, want the VM gone from it", req.Box)
	}
}

// TestDown_DeallocatesTheVM covers 'down' of a running VM, and of one stopped
// from inside the guest, which is still allocated and billed: both are
// deallocated.
func TestDown_DeallocatesTheVM(t *testing.T) {
	t.Parallel()

	for _, power := range []string{"running", "stopped"} {
		t.Run(power, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			rg, vmName := where(upBox(t, p).Box)
			f.setPowerState(rg, vmName, power)

			req := found(t, p, defaultConfig(), false)
			if err := p.Down(context.Background(), req); err != nil {
				t.Fatalf("Down: %v", err)
			}

			if power, _ := f.vm(rg, vmName); power != "deallocated" {
				t.Errorf("power state = %q, want deallocated: a stopped but allocated VM is still billed", power)
			}

			if req.Box.Status != provider.StatusDown {
				t.Errorf("Status = %q, want down", req.Box.Status)
			}
		})
	}
}

// TestDown_LeavesADeallocatedVMAlone covers 'down' of a box that is down
// already: it is safe to repeat, and sends the VM nothing.
func TestDown_LeavesADeallocatedVMAlone(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, vmName := where(upBox(t, p).Box)
	f.setPowerState(rg, vmName, "deallocated")

	req := found(t, p, defaultConfig(), false)
	writes := f.writeCount()
	req.Progress = func(step string) { t.Errorf("unexpected step on an already deallocated VM: %s", step) }

	if err := p.Down(context.Background(), req); err != nil {
		t.Fatalf("Down: %v", err)
	}

	if f.writeCount() != writes || req.Box.Status != provider.StatusDown {
		t.Errorf("Down wrote %d times, left the box %q; want nothing sent, and the box down",
			f.writeCount()-writes, req.Box.Status)
	}
}

// TestDown_AVMDeletedAsItIsStopped covers a VM deleted between Find and
// 'down': there is nothing to stop, and the box is incomplete.
func TestDown_AVMDeletedAsItIsStopped(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	upBox(t, p)

	req := found(t, p, defaultConfig(), false)

	f.before("VirtualMachinesClient.BeginDeallocate", func() { f.deleteVM(where(req.Box)) })

	if err := p.Down(context.Background(), req); err != nil {
		t.Fatalf("Down: %v", err)
	}

	if req.Box.Status != provider.StatusIncomplete || req.Box.VMID != "" {
		t.Errorf("box = %+v, want it incomplete", req.Box)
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

	if req.Box.Status == provider.StatusDown {
		t.Error("the box was recorded as stopped although it is still running")
	}
}

// TestUp_WaitsForATransientPowerState covers 'up' shortly after 'down': the
// VM is still deallocating, and must be waited for and then started rather
// than reported as an error.
func TestUp_WaitsForATransientPowerState(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, vmName := where(upBox(t, p).Box)

	f.setTransientPowerState(rg, vmName, "deallocating", "deallocated", 2)

	if err := p.Up(context.Background(), found(t, p, defaultConfig(), false)); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if power, _ := f.vm(rg, vmName); power != "running" {
		t.Errorf("power state = %q, want the VM started once it settled", power)
	}
}

func TestUp_GivesUpOnAPowerStateThatNeverSettles(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	p.timing.powerDeadline = 20 * time.Millisecond

	rg, vmName := where(upBox(t, p).Box)
	f.setPowerState(rg, vmName, "starting")

	err := p.Up(context.Background(), found(t, p, defaultConfig(), false))
	if err == nil || !strings.Contains(err.Error(), "did not reach a stable power state") {
		t.Errorf("Up error = %v, want a timeout waiting for the power state", err)
	}
}

// TestUp_RefusesANetworkResourceNotTheBoxs covers a VNet, public IP or NIC in
// the box's group, under the name a create of its VM updates, that is not
// tagged as the box's: someone else's, put there by hand, or an earlier
// codebox's. Neither a rebuild nor the finishing of the box, once its VM is
// gone, takes it over: CheckRebuild refuses it before 'up --recreate'
// destroys the VM, and the create before it changes anything.
func TestUp_RefusesANetworkResourceNotTheBoxs(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{kindVNet, kindPublicIP, kindNIC} {
		for name, tc := range map[string]struct {
			tags map[string]string
			want error
		}{
			"untagged":             {nil, provider.ErrForeign},
			"another box's":        {ownTags("other"), provider.ErrForeign},
			"an earlier codebox's": {legacyTags("mybox"), provider.ErrConflict},
		} {
			t.Run(kind+", "+name, func(t *testing.T) {
				t.Parallel()

				p, f := newTestProvider(t)
				rg, vmName := where(upBox(t, p).Box)

				f.setNetworkTags(t, rg, kind, tc.tags)

				req := found(t, p, defaultConfig(), true)
				writes := f.writeCount()

				if err := p.CheckRebuild(context.Background(), req); !errors.Is(err, tc.want) ||
					!strings.Contains(err.Error(), kind) {
					t.Errorf("CheckRebuild = %v, want %v naming the %s", err, tc.want, kind)
				}

				f.deleteVM(rg, vmName)

				if err := p.Up(context.Background(), req); !errors.Is(err, tc.want) {
					t.Errorf("Up = %v, want %v", err, tc.want)
				}

				if f.writeCount() != writes || !maps.Equal(f.networkTags(t, rg, kind), tc.tags) && tc.tags != nil {
					t.Errorf("the refused create changed something in Azure")
				}
			})
		}
	}

	// A network resource that cannot be read is no answer.
	p, f := newTestProvider(t)
	upBox(t, p)
	f.failOn("PublicIPAddressesClient.Get", http.StatusForbidden)

	if err := p.CheckRebuild(context.Background(), found(t, p, defaultConfig(), true)); err == nil {
		t.Error("CheckRebuild succeeded although the public IP could not be read")
	}
}

// TestUp_KeepsTagsSomeoneGaveTheBoxsResources covers the box's network
// resources, which a rebuild updates under their names: the update replaces
// codebox's tags, recased ones among them, with those the rebuild has, and
// keeps the tags someone else gave them.
func TestUp_KeepsTagsSomeoneGaveTheBoxsResources(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, _ := where(upBox(t, p).Box)

	for _, kind := range []string{kindVNet, kindPublicIP, kindNIC} {
		tags := recased(f.networkTags(t, rg, kind))
		tags["cost-center"] = "42"
		f.setNetworkTags(t, rg, kind, tags)
	}

	req := found(t, p, defaultConfig(), false)
	req.Box.Profile = "go"

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	if err := p.Up(context.Background(), found(t, p, defaultConfig(), true)); err != nil {
		t.Fatalf("Up: %v", err)
	}

	want := provider.Labels("mybox", "go", Name, map[string]string{tagVMSize: DefaultVMSize, "cost-center": "42"})

	for _, kind := range []string{kindVNet, kindPublicIP, kindNIC} {
		if got := f.networkTags(t, rg, kind); !maps.Equal(got, want) {
			t.Errorf("%s tags = %v, want %v", kind, got, want)
		}
	}
}

// TestUp_RefusesSettingsAResumeIgnores covers 'up' of a box that has a VM,
// with a size or region given explicitly: a VM keeps those it was created
// with, so one that is not the VM's is refused, before anything changes,
// rather than passed over in silence. Rebuilding the VM is how its size
// changes, and a create of the box's VM takes the size it is given.
func TestUp_RefusesSettingsAResumeIgnores(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		cfg *Config

		// untagged takes the size off the VM's tags, and stale has them
		// say another than the VM's; rebuild deletes the VM first; create
		// sends a create request.
		untagged, stale, rebuild, create bool

		wantErr string
	}{
		"its own size, in another case":   {cfg: &Config{VMSize: "STANDARD_D2ADS_V6", VMSizeSet: true}},
		"its own region, in another case": {cfg: &Config{Location: "CanadaCentral", LocationSet: true}},
		"another size, not given":         {cfg: &Config{VMSize: "Standard_D8ads_v6"}},
		"its own size, as its VM has it": {
			cfg: &Config{VMSize: DefaultVMSize, VMSizeSet: true}, untagged: true,
		},
		"another size": {
			cfg:     &Config{VMSize: "Standard_D8ads_v6", VMSizeSet: true},
			wantErr: "add --recreate to the command to rebuild the box's VM with size Standard_D8ads_v6",
		},
		"another size, with a create request": {
			cfg: &Config{VMSize: "Standard_D8ads_v6", VMSizeSet: true}, create: true,
			wantErr: "applies only when the VM is created",
		},
		"another region": {cfg: &Config{Location: "eastus", LocationSet: true}, wantErr: "cannot be moved"},
		"its own size, which its tags do not say": {
			cfg: &Config{VMSize: DefaultVMSize, VMSizeSet: true}, stale: true,
		},
		"the size its tags say, which it does not have": {
			cfg: &Config{VMSize: "Standard_D8ads_v6", VMSizeSet: true}, stale: true,
			wantErr: "add --recreate",
		},
		"another size, for a VM rebuilt": {
			cfg: &Config{VMSize: "Standard_D8ads_v6", VMSizeSet: true}, rebuild: true, create: true,
		},
		"its own image, in another case": {
			cfg: &Config{Image: strings.ToLower(DefaultImage), ImageSet: true},
		},
		"another image, not given": {cfg: &Config{Image: olderImage}},
		"another image": {
			cfg:     &Config{Image: olderImage, ImageSet: true},
			wantErr: "add --recreate to the command to rebuild the box's VM from image " + olderImage,
		},
		"another image, for a VM rebuilt": {
			cfg: &Config{Image: olderImage, ImageSet: true}, rebuild: true, create: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			rg, vmName := where(upBox(t, p).Box)

			f.setPowerState(rg, vmName, "deallocated")

			if tc.untagged {
				f.setVMTags(rg, vmName, ownTags("mybox"))
			}

			if tc.stale {
				tags := ownTags("mybox")
				tags[tagVMSize] = "Standard_D8ads_v6"
				f.setVMTags(rg, vmName, tags)
			}

			if tc.rebuild {
				f.deleteVM(rg, vmName)
			}

			req := found(t, p, tc.cfg, tc.create)
			writes := f.writeCount()

			err := p.Up(context.Background(), req)

			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Up: %v", err)
				}

				if _, size := f.vmSettings(t, req.Box); tc.rebuild && tc.cfg.VMSizeSet && size != tc.cfg.VMSize {
					t.Errorf("rebuilt VM size = %q, want %q", size, tc.cfg.VMSize)
				}

				if tc.rebuild && tc.cfg.ImageSet {
					vm := f.model(t, req.Box.Resources[KeyResourceGroup], req.Box.Resources[KeyVMName])
					if got := imageOf(&vm); got != tc.cfg.Image || req.Box.Image != tc.cfg.Image {
						t.Errorf("rebuilt VM image = %q, recorded as %q; want %q", got, req.Box.Image, tc.cfg.Image)
					}
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Up = %v, want one mentioning %q", err, tc.wantErr)
			}

			// The flags the command was given, such as the subscription,
			// are the user's to keep: no command line is spelled out
			// without them.
			if err != nil && strings.Contains(err.Error(), "codebox up") {
				t.Errorf("Up = %v, which spells out a command", err)
			}

			if power, _ := f.vm(rg, vmName); f.writeCount() != writes || power != "deallocated" {
				t.Errorf("the refused resume changed something in Azure; the VM is %s", power)
			}
		})
	}
}

// TestDestroyVM_RechecksTheNetwork covers a network resource of the box's
// retagged after CheckRebuild accepted a rebuild, while the user was asked
// to confirm it: the create that follows DestroyVM would refuse the
// resource once the VM is gone, so DestroyVM refuses it first, changing
// nothing, and the VM and its disk survive.
func TestDestroyVM_RechecksTheNetwork(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{kindVNet, kindPublicIP, kindNIC} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			upBox(t, p)

			req := found(t, p, defaultConfig(), true)
			req.Box.Profile = "go"
			rg, vmName := where(req.Box)

			if err := p.CheckRebuild(context.Background(), req); err != nil {
				t.Fatalf("CheckRebuild: %v", err)
			}

			f.setNetworkTags(t, rg, kind, ownTags("other"))

			writes := f.writeCount()

			err := p.DestroyVM(context.Background(), provider.Request{Box: req.Box, Config: req.Config})
			if !errors.Is(err, provider.ErrForeign) || !strings.Contains(err.Error(), kind) {
				t.Errorf("DestroyVM = %v, want ErrForeign naming the %s", err, kind)
			}

			if _, ok := f.vm(rg, vmName); !ok || !f.hasOSDisk(rg, vmName) || f.writeCount() != writes {
				t.Errorf("DestroyVM changed something in Azure: VM kept %v, its disk kept %v", ok, f.hasOSDisk(rg, vmName))
			}
		})
	}
}

// TestUp_RechecksTheVMOnceItSettles covers a VM changed while 'up' waits for
// it to settle, which can take minutes: retagged as another's, deleted and
// another made under its name, or deleted. The VM is started by its name,
// so what has the name once the wait is over must still be the VM found,
// and the box's: otherwise nothing is started.
func TestUp_RechecksTheVMOnceItSettles(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		// change is made as the nth request to api is sent.
		api    string
		nth    int
		change func(f *fakeAzure, rg, vmName string)
		want   error
	}{
		"retagged as another box's": {
			api: "VirtualMachinesClient.InstanceView", nth: 2,
			change: func(f *fakeAzure, rg, vmName string) { f.setVMTags(rg, vmName, ownTags("other")) },
			want:   provider.ErrNotOwned,
		},
		"replaced by another of its name": {
			api: "VirtualMachinesClient.InstanceView", nth: 2,
			change: func(f *fakeAzure, rg, vmName string) {
				f.deleteVM(rg, vmName)
				f.addVM(rg, vmName, "deallocated", ownTags("mybox"))
			},
			want: provider.ErrConflict,
		},
		"deleted once it settled": {
			api: "VirtualMachinesClient.Get", nth: 2,
			change: func(f *fakeAzure, rg, vmName string) { f.deleteVM(rg, vmName) },
			want:   provider.ErrNeedsCreate,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			rg, vmName := where(upBox(t, p).Box)

			f.setTransientPowerState(rg, vmName, "deallocating", "deallocated", 2)

			req := found(t, p, defaultConfig(), false)

			var sent int

			f.before(tc.api, func() {
				if sent++; sent == tc.nth {
					tc.change(f, rg, vmName)
				}
			})

			writes := f.writeCount()

			if err := p.Up(context.Background(), req); !errors.Is(err, tc.want) {
				t.Errorf("Up = %v, want %v", err, tc.want)
			}

			if f.writeCount() != writes || f.called("VirtualMachinesClient.BeginStart") {
				t.Error("Up changed something in Azure, or started a VM")
			}
		})
	}
}
