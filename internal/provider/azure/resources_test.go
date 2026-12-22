package azure

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
)

// legacyTags returns the tags an earlier codebox gave the group of the box
// called name.
func legacyTags(name string) map[string]string {
	return map[string]string{provider.LabelManaged: "true", provider.LabelBox: name, "codebox-key": "0123456789abcdef"}
}

// TestFind_MapsPowerState covers the box's status, which is its VM's: a VM
// stopped from inside the guest is down, but still allocated, and billed,
// which the log says.
func TestFind_MapsPowerState(t *testing.T) {
	t.Parallel()

	for power, want := range map[string]string{
		"running":     provider.StatusUp,
		"deallocated": provider.StatusDown,
		"stopped":     provider.StatusDown,
		"starting":    "starting",
	} {
		t.Run(power, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)

			var logs bytes.Buffer

			p.log = slog.New(slog.NewTextHandler(&logs, nil))

			rg, vmName := where(upBox(t, p).Box)
			f.setPowerState(rg, vmName, power)

			box := found(t, p, defaultConfig(), false).Box
			if box.Status != want || box.VMID == "" || box.Image != DefaultImage {
				t.Errorf("Find = %+v, want %q, with the VM's ID and image", box, want)
			}

			if warned := strings.Contains(logs.String(), "still billed"); warned != (power == "stopped") {
				t.Errorf("Find warned of a VM still billed: %v, for a VM %s:\n%s", warned, power, logs.String())
			}
		})
	}
}

// TestFind_RecordsWhereTheBoxIs covers what Find captures of a box: its
// resource group, its VM, the subscription and region they are in, and what
// the box was created with.
func TestFind_RecordsWhereTheBoxIs(t *testing.T) {
	t.Parallel()

	p, _ := newTestProvider(t)

	req := createRequest("mybox")
	req.Box.Profile = "python"

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	box := found(t, p, defaultConfig(), false).Box

	if box.Name != "mybox" || box.Provider != Name || box.Profile != "python" || box.VMID != req.Box.VMID {
		t.Errorf("Find = %+v, want mybox of azure, with profile python and VMID %q", box, req.Box.VMID)
	}

	for _, k := range []string{KeyResourceGroup, KeyVMName, KeySubscriptionID, KeyLocation, KeyVMSize} {
		if box.Resources[k] != req.Box.Resources[k] {
			t.Errorf("Find reports %s %q, want %q", k, box.Resources[k], req.Box.Resources[k])
		}
	}
}

// TestFind_TakesSettingsFromTheVMElseTheGroup: what a box was created with is
// what its VM's tags say, and, once its VM is gone, what its group's do.
func TestFind_TakesSettingsFromTheVMElseTheGroup(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, vmName := where(upBox(t, p).Box)

	f.setGroupTags(rg, provider.Labels("mybox", "go", Name, map[string]string{tagVMSize: "Standard_D8ads_v6"}))
	f.setVMTags(rg, vmName, provider.Labels("mybox", "python", Name, map[string]string{tagVMSize: "Standard_D4ads_v6"}))

	if b := found(t, p, defaultConfig(), false).Box; b.Profile != "python" ||
		b.Resources[KeyVMSize] != "Standard_D4ads_v6" {
		t.Errorf("Find = %+v, want the VM's profile python and size Standard_D4ads_v6", b)
	}

	f.deleteVM(rg, vmName)

	if b := found(t, p, defaultConfig(), false).Box; b.Profile != "go" ||
		b.Resources[KeyVMSize] != "Standard_D8ads_v6" || b.Status != provider.StatusIncomplete {
		t.Errorf("Find = %+v, want an incomplete box with the group's profile go and size Standard_D8ads_v6", b)
	}
}

// TestFind_RefusesALegacyBox covers a box an earlier codebox created, which
// kept a record of it on the machine that created it: Find names its group,
// and refuses it.
func TestFind_RefusesALegacyBox(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.addResourceGroup("codebox-mybox", legacyTags("mybox"))

	if _, err := p.Find(context.Background(), defaultConfig(), "mybox"); !errors.Is(err, provider.ErrConflict) ||
		!strings.Contains(err.Error(), "codebox-mybox") {
		t.Errorf("Find = %v, want ErrConflict naming the group", err)
	}
}

// TestFind_RefusesABoxTwoGroupsClaim covers a box created on two machines at
// once, each in a group of its own: which is the box's is not for codebox to
// guess. The second group comes on the list's second page, so that the box
// is not taken from the first alone. A group tagged with the box's name that
// codebox did not create is passed over.
func TestFind_RefusesABoxTwoGroupsClaim(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)

	f.addResourceGroup("a-tagged-by-hand", map[string]string{provider.LabelBox: "mybox"})
	f.addResourceGroup("codebox-mybox-000000000001", ownTags("mybox"))
	f.addResourceGroup("codebox-mybox-000000000002", ownTags("mybox"))

	_, err := p.Find(context.Background(), defaultConfig(), "mybox")
	if !errors.Is(err, provider.ErrConflict) || !strings.Contains(err.Error(), "codebox-mybox-000000000001") ||
		!strings.Contains(err.Error(), "codebox-mybox-000000000002") || strings.Contains(err.Error(), "a-tagged") {
		t.Errorf("Find = %v, want ErrConflict naming both of the box's groups", err)
	}

	f.deleteResourceGroup("codebox-mybox-000000000002")

	if b := found(t, p, defaultConfig(), false).Box; b.Resources[KeyResourceGroup] != "codebox-mybox-000000000001" {
		t.Errorf("Find = %+v, want the box's one group", b)
	}
}

// TestFind_RefusesABoxTwoVMsClaim covers a box whose group has two VMs tagged
// as its own, the second on the list's second page: which is the box's is
// not for codebox to guess. A VM in the group that is not tagged as the
// box's is not the box's.
func TestFind_RefusesABoxTwoVMsClaim(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)

	rg, vmName := where(upBox(t, p).Box)
	f.addVM(rg, "codebox-000000000000", "running", map[string]string{"owner": "someone"})

	if b := found(t, p, defaultConfig(), false).Box; b.Resources[KeyVMName] != vmName {
		t.Errorf("Find = %+v, want the box's VM, %s", b, vmName)
	}

	f.addVM(rg, "codebox-ffffffffffff", "running", ownTags("mybox"))

	if _, err := p.Find(context.Background(), defaultConfig(), "mybox"); !errors.Is(err, provider.ErrConflict) ||
		!strings.Contains(err.Error(), vmName) || !strings.Contains(err.Error(), "codebox-ffffffffffff") {
		t.Errorf("Find = %v, want ErrConflict naming both VMs", err)
	}
}

// TestFind_ABoxDeletedWhileItIsRead covers a box deleted, as by 'codebox rm'
// on another machine, between Find reading its group and the VMs in it: the
// box is gone. A VM deleted between being listed and read leaves the box
// incomplete.
func TestFind_ABoxDeletedWhileItIsRead(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, vmName := where(upBox(t, p).Box)

	f.before("VirtualMachinesClient.Get", func() { f.deleteVM(rg, vmName) })

	if b := found(t, p, defaultConfig(), false).Box; b.Status != provider.StatusIncomplete || b.VMID != "" {
		t.Errorf("Find = %+v, want the box incomplete", b)
	}

	f.before("VirtualMachinesClient.NewListPager", func() { f.deleteResourceGroup(rg) })

	if b, err := p.Find(context.Background(), defaultConfig(), "mybox"); b != nil || err != nil {
		t.Errorf("Find = %+v, %v; want nothing", b, err)
	}
}

// TestFind_ReportsWhatItCannotRead: a box Find could not read all of is not
// taken for a box that does not exist.
func TestFind_ReportsWhatItCannotRead(t *testing.T) {
	t.Parallel()

	for _, api := range []string{
		"ResourceGroupsClient.NewListPager", "VirtualMachinesClient.NewListPager", "VirtualMachinesClient.Get",
	} {
		t.Run(api, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			upBox(t, p)
			f.failOn(api, http.StatusForbidden)

			if b, err := p.Find(context.Background(), defaultConfig(), "mybox"); err == nil {
				t.Errorf("Find = %+v, want the failure", b)
			}

			if b, err := p.List(context.Background(), defaultConfig()); err == nil {
				t.Errorf("List = %+v, want the failure", b)
			}
		})
	}
}

// TestFind_NotConfiguredWithoutASubscription: with no subscription named by a
// flag or the environment, this machine cannot look for Azure boxes, which
// is not a failed search.
func TestFind_NotConfiguredWithoutASubscription(t *testing.T) {
	t.Setenv("AZURE_SUBSCRIPTION_ID", "")

	p, f := newTestProvider(t)

	if _, err := p.Find(context.Background(), &Config{}, "mybox"); !errors.Is(err, provider.ErrNotConfigured) {
		t.Errorf("Find = %v, want ErrNotConfigured", err)
	}

	if _, err := p.List(context.Background(), nil); !errors.Is(err, provider.ErrNotConfigured) {
		t.Errorf("List = %v, want ErrNotConfigured", err)
	}

	req := createRequest("mybox")
	req.Config = &Config{VMSize: DefaultVMSize, Location: DefaultLocation}

	if err := p.Up(context.Background(), req); !errors.Is(err, provider.ErrNotConfigured) {
		t.Errorf("Up = %v, want ErrNotConfigured", err)
	}

	if _, err := p.Find(context.Background(), struct{}{}, "mybox"); err == nil {
		t.Error("Find took another provider's configuration")
	}

	if f.callCount() != 0 {
		t.Errorf("Azure was called: %v", f.callsSince(0))
	}

	// The environment's subscription is looked in.
	t.Setenv("AZURE_SUBSCRIPTION_ID", testSubscription)

	if b, err := p.Find(context.Background(), &Config{}, "mybox"); b != nil || err != nil {
		t.Errorf("Find = %+v, %v; want nothing found", b, err)
	}
}

// TestList_ReadsEveryPage covers a subscription with more resource groups
// than a page holds: List reads them all, and reports every box, sorted, as
// Find would find it -- an earlier codebox's, and one two groups claim,
// among them -- and nothing that is not a box's.
func TestList_ReadsEveryPage(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	f.pageSize = 1

	for i := range 3 {
		name := "box" + strconv.Itoa(i)
		f.addResourceGroup("codebox-"+name+"-000000000000", ownTags(name))
	}

	f.addVM("codebox-box1-000000000000", "codebox-000000000001", "deallocated", ownTags("box1"))
	f.addResourceGroup("codebox-box2-000000000001", ownTags("box2"))
	f.addResourceGroup("codebox-old", legacyTags("old"))
	f.addResourceGroup("unlabeled", nil)
	f.addResourceGroup("bad-name", map[string]string{provider.LabelManaged: "true", provider.LabelBox: "-x"})

	boxes, err := p.List(context.Background(), defaultConfig())
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	var got []string

	for _, b := range boxes {
		got = append(got, b.Name+" "+b.Status)

		if b.Provider != Name {
			t.Errorf("List reports %s of %q, want azure", b.Name, b.Provider)
		}
	}

	if want := "box0 incomplete, box1 down, box2 conflict, old conflict"; strings.Join(got, ", ") != want {
		t.Errorf("List = %v, want %s", got, want)
	}
}

// TestList_PassesOverABoxDeletedWhileItIsRead: a box whose group goes as List
// reads it is gone, and the others are listed.
func TestList_PassesOverABoxDeletedWhileItIsRead(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, _ := where(upBox(t, p).Box)

	f.before("VirtualMachinesClient.NewListPager", func() { f.deleteResourceGroup(rg) })

	if boxes, err := p.List(context.Background(), defaultConfig()); err != nil || len(boxes) != 0 {
		t.Errorf("List = %v, %v; want nothing", boxes, err)
	}
}

// TestTagFilter_QuotesItsValues: a value is quoted as OData quotes it, so
// that no box name can change what a filter selects.
func TestTagFilter_QuotesItsValues(t *testing.T) {
	t.Parallel()

	if got, want := tagFilter("codebox-box", "o'x"), "tagName eq 'codebox-box' and tagValue eq 'o''x'"; got != want {
		t.Errorf("tagFilter = %q, want %q", got, want)
	}
}

// TestOperations_RefuseAVMNoLongerTheBoxs covers a box whose VM was retagged
// since Find found it, while its group was not: every operation refuses,
// changing nothing, since each would act on the VM, or delete it with the
// group.
func TestOperations_RefuseAVMNoLongerTheBoxs(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	upBox(t, p)

	box := found(t, p, defaultConfig(), false).Box
	f.setVMTags(box.Resources[KeyResourceGroup], box.Resources[KeyVMName], ownTags("other"))

	writes := f.writeCount()

	for name, op := range map[string]func(provider.Request) error{
		"Up":           func(req provider.Request) error { return p.Up(context.Background(), req) },
		"Down":         func(req provider.Request) error { return p.Down(context.Background(), req) },
		"DestroyVM":    func(req provider.Request) error { return p.DestroyVM(context.Background(), req) },
		"Delete":       func(req provider.Request) error { return p.Delete(context.Background(), req) },
		"CheckRebuild": func(req provider.Request) error { return p.CheckRebuild(context.Background(), req) },
	} {
		if err := op(provider.Request{Box: box, Config: defaultConfig()}); !errors.Is(err, provider.ErrNotOwned) {
			t.Errorf("%s = %v, want ErrNotOwned", name, err)
		}
	}

	if f.writeCount() != writes {
		t.Error("the refused operations changed something in Azure")
	}
}

// TestOperations_RefuseAVMMadeSinceUnderTheSameName covers the box's VM
// deleted, and another made in its place, under its name and with its tags,
// since Find found the box: it is not the VM Find found, and no operation
// acts on it, or makes another beside it.
func TestOperations_RefuseAVMMadeSinceUnderTheSameName(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	upBox(t, p)

	box := found(t, p, defaultConfig(), false).Box
	rg, vmName := box.Resources[KeyResourceGroup], box.Resources[KeyVMName]

	f.deleteVM(rg, vmName)
	f.addVM(rg, vmName, "running", ownTags("mybox"))

	writes := f.writeCount()

	for name, op := range map[string]func(provider.Request) error{
		"Up":        func(req provider.Request) error { return p.Up(context.Background(), req) },
		"Down":      func(req provider.Request) error { return p.Down(context.Background(), req) },
		"DestroyVM": func(req provider.Request) error { return p.DestroyVM(context.Background(), req) },
	} {
		if err := op(provider.Request{Box: box, Config: defaultConfig()}); !errors.Is(err, provider.ErrConflict) {
			t.Errorf("%s = %v, want ErrConflict", name, err)
		}
	}

	if f.writeCount() != writes {
		t.Error("the refused operations changed something in Azure")
	}
}

// TestOperations_ReportWhatTheyCannotRead: an operation that cannot read the
// box's VM does not take it as gone.
func TestOperations_ReportWhatTheyCannotRead(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	upBox(t, p)

	req := found(t, p, defaultConfig(), false)

	f.failOn("VirtualMachinesClient.Get", http.StatusForbidden)

	if err := p.Down(context.Background(), req); err == nil || req.Box.VMID == "" {
		t.Errorf("Down = %v, left the box %+v; want the failure, and the box as it was", err, req.Box)
	}
}

// recased returns tags with their names in title case, as someone might
// retype them in the Azure portal: Codebox-Box for codebox-box.
func recased(tags map[string]string) map[string]string {
	out := map[string]string{}

	for k, v := range tags {
		parts := strings.Split(k, "-")

		for i, part := range parts {
			if part != "" {
				parts[i] = strings.ToUpper(part[:1]) + part[1:]
			}
		}

		out[strings.Join(parts, "-")] = v
	}

	return out
}

// TestFind_ReadsCodeboxsTagsWhateverTheirCase: Azure takes a tag's name
// whatever its case, so a box whose tags were recased in the Azure portal is
// the same box: found, operated on as its own, and not tagged again for it.
// An earlier codebox's box, recased, is still refused.
func TestFind_ReadsCodeboxsTagsWhateverTheirCase(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)

	req := createRequest("mybox")
	req.Box.Profile = "python"

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	rg, vmName := where(req.Box)

	f.setGroupTags(rg, recased(f.resourceGroupTags(rg)))
	f.setVMTags(rg, vmName, recased(plainTags(f.model(t, rg, vmName).Tags)))

	if _, ok := f.resourceGroupTags(rg)["Codebox-Box"]; !ok {
		t.Fatalf("group tags = %v, want them recased", f.resourceGroupTags(rg))
	}

	box := found(t, p, defaultConfig(), false).Box
	if box.Status != provider.StatusUp || box.Profile != "python" || box.Resources[KeyVMSize] != DefaultVMSize {
		t.Errorf("Find = %+v, want the box up, with profile python and size %s", box, DefaultVMSize)
	}

	if boxes, err := p.List(context.Background(), defaultConfig()); err != nil || len(boxes) != 1 ||
		boxes[0].Status != provider.StatusUp {
		t.Errorf("List = %v, %v; want the box, up", boxes, err)
	}

	if err := p.DestroyVM(context.Background(), provider.Request{Box: box, Config: defaultConfig()}); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	if f.called("ResourceGroupsClient.Update") {
		t.Errorf("the group was tagged again for what its tags say already: %v", f.resourceGroupTags(rg))
	}

	f.setGroupTags(rg, recased(legacyTags("mybox")))

	if _, err := p.Find(context.Background(), defaultConfig(), "mybox"); !errors.Is(err, provider.ErrConflict) {
		t.Errorf("Find = %v, want ErrConflict", err)
	}
}

// TestFind_RefusesAnEarlierCodeboxsVMInTheBoxsGroup covers a VM an earlier
// codebox tagged as the box's in a group this one made: the box is as much
// an earlier codebox's as a group of its would make it.
func TestFind_RefusesAnEarlierCodeboxsVMInTheBoxsGroup(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, _ := where(upBox(t, p).Box)

	f.addVM(rg, "codebox-old", "running", legacyTags("mybox"))

	if _, err := p.Find(context.Background(), defaultConfig(), "mybox"); !errors.Is(err, provider.ErrConflict) ||
		!strings.Contains(err.Error(), "codebox-old") {
		t.Errorf("Find = %v, want ErrConflict naming the VM", err)
	}

	if boxes, err := p.List(context.Background(), defaultConfig()); err != nil || len(boxes) != 1 ||
		boxes[0].Status != provider.StatusConflict {
		t.Errorf("List = %v, %v; want the box, conflict", boxes, err)
	}
}
