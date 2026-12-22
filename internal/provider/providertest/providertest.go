// Package providertest is a conformance suite for provider.Provider
// implementations.
//
// Every provider must behave the same way in the situations the suite sets
// up: how a box is found, what its lifecycle does, and which resources an
// operation may act on. Each scenario gets a fresh provider and fake cloud.
package providertest

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
)

// VMState is what the fake cloud holds for a box's VM.
type VMState string

// The states of a box's VM.
const (
	VMAbsent  VMState = "absent"
	VMRunning VMState = "running"
	VMStopped VMState = "stopped"
)

// Cloud is a provider's fake cloud, as the suite drives and observes it.
//
// The methods that set up a situation act out of band, as someone using the
// cloud's console would, or another machine's codebox, never through the
// provider.
type Cloud interface {
	// Config returns the provider configuration a box is created with.
	Config() provider.Config

	// InvalidRebuilds returns configurations that a box created with Config
	// cannot be rebuilt with, by what is wrong with each.
	InvalidRebuilds() map[string]provider.Config

	// Writes returns how many requests that change something the provider
	// has sent so far.
	Writes() int

	// VM reports the state of the VM labeled as the box name's.
	VM(name string) VMState

	// VisitLabels calls visit on each resource's labels under the fake's
	// lock. Changes made by visit persist in the fake.
	VisitLabels(visit func(map[string]string))

	// StopVM stops the box's VM, and DeleteVM deletes it, leaving the rest
	// of its resources.
	StopVM(t *testing.T, name string)
	DeleteVM(t *testing.T, name string)

	// Duplicate makes a second VM labeled as the box name's, as two
	// machines creating the box at once could.
	Duplicate(t *testing.T, name string)

	// Occupy makes a resource that is not the box name's under a name the
	// box's create needs, and reports whether there is such a name: a
	// provider whose creates need none returns false.
	Occupy(name string) bool
}

// ImmutableSurvivors is implemented by a Cloud whose provider cannot change
// the labels of what survives of a box once its VM is destroyed -- podman's
// images and networks keep the labels they were made with -- and so records
// a rebuild's profile only when it creates the new VM.
type ImmutableSurvivors interface {
	ImmutableSurvivors()
}

// Run runs every scenario with an independent fake cloud.
func Run(t *testing.T, newProvider func(*testing.T) (provider.Provider, Cloud)) {
	t.Helper()

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()

			p, c := newProvider(t)
			sc.run(&env{t: t, ctx: t.Context(), p: p, c: c})
		})
	}
}

// scenario is one situation the suite sets up, and what every provider must
// do in it.
type scenario struct {
	name string
	run  func(e *env)
}

var scenarios = []scenario{
	{name: "create", run: testCreate},
	{name: "find tells boxes apart", run: testFindTellsBoxesApart},
	{name: "a box that does not exist", run: testNoBox},
	{name: "down and resume", run: testDownAndResume},
	{name: "resume a running box", run: testResumeRunning},
	{name: "a create request for a box with a VM resumes it", run: testCreateAgain},
	{name: "a VM stopped out of band", run: testStoppedOutOfBand},
	{name: "a VM deleted out of band", run: testVMDeletedOutOfBand},
	{name: "destroy the VM and rebuild it", run: testDestroyAndRebuild},
	{name: "delete", run: testDelete},
	{name: "an incomplete box", run: testIncompleteBox},
	{name: "operations on a box found before it was rebuilt leave the new VM alone", run: testStaleBox},
	{name: "resources no longer labeled as the box's are refused", run: testNotOwnedRefused},
	{name: "an earlier codebox's box is refused", run: testLegacy},
	{name: "unknown ownership schema", run: testUnknownSchema},
	{name: "a box two VMs claim is refused", run: testConflict},
	{name: "a resource holding a name the create needs blocks it", run: testOccupied},
	{name: "rebuild settings are checked before anything is destroyed", run: testCheckRebuild},
	{name: "the VM's identity changes when it is rebuilt", run: testVMIdentity},
	{name: "the profile is recorded, and a rebuild records its own", run: testProfile},
}

// env is one scenario's provider and cloud.
type env struct {
	t   *testing.T
	ctx context.Context
	p   provider.Provider
	c   Cloud
}

// visitBox finds resources by their labels, including those from earlier
// releases. Read the fake directly so a bug in Find cannot hide leftovers.
func (e *env) visitBox(name string, visit func(map[string]string)) {
	e.c.VisitLabels(func(labels map[string]string) {
		if labels[provider.LabelManaged] == "true" && labels[provider.LabelBox] == name {
			visit(labels)
		}
	})
}

func (e *env) hasResources(name string) bool {
	found := false

	e.visitBox(name, func(map[string]string) { found = true })

	return found
}

// newBox returns the box called name as the caller has it before it is
// created: its name, provider and profile alone.
func (e *env) newBox(name string) *provider.Box {
	return &provider.Box{Name: name, Provider: e.p.Name(), Profile: "python"}
}

// existing returns the request for acting on b as it exists.
func (e *env) existing(b *provider.Box) provider.Request {
	return provider.Request{Box: b, Config: e.c.Config()}
}

// create returns the request for creating b's VM.
func (e *env) create(b *provider.Box) provider.Request {
	req := e.existing(b)
	req.Create = &provider.CreateInputs{AuthKey: provider.NewSecret("test-key")}

	return req
}

// find returns the box called name, as Find finds it, failing the test if
// Find fails.
func (e *env) find(name string) *provider.Box {
	e.t.Helper()

	b, err := e.p.Find(e.ctx, e.c.Config(), name)
	if err != nil {
		e.t.Fatalf("Find(%s): %v", name, err)
	}

	return b
}

// found returns the box called name, which must exist.
func (e *env) found(name string) *provider.Box {
	e.t.Helper()

	b := e.find(name)
	if b == nil {
		e.t.Fatalf("Find(%s) found nothing", name)
	}

	return b
}

// createdBox creates the box called name, and returns it as Find finds it.
func (e *env) createdBox(name string) *provider.Box {
	e.t.Helper()

	e.mustUp(e.create(e.newBox(name)))

	return e.found(name)
}

func (e *env) mustUp(req provider.Request) {
	e.t.Helper()

	if err := e.p.Up(e.ctx, req); err != nil {
		e.t.Fatalf("Up: %v", err)
	}
}

func (e *env) mustDown(req provider.Request) {
	e.t.Helper()

	if err := e.p.Down(e.ctx, req); err != nil {
		e.t.Fatalf("Down: %v", err)
	}
}

func (e *env) mustDestroyVM(req provider.Request) {
	e.t.Helper()

	if err := e.p.DestroyVM(e.ctx, req); err != nil {
		e.t.Fatalf("DestroyVM: %v", err)
	}
}

func (e *env) mustDelete(req provider.Request) {
	e.t.Helper()

	if err := e.p.Delete(e.ctx, req); err != nil {
		e.t.Fatalf("Delete: %v", err)
	}
}

// expect checks the state of the VM of the box "mybox" in the cloud, and the
// box's status as Find reports it, and returns the box as Find found it.
func (e *env) expect(vm VMState, status string) *provider.Box {
	e.t.Helper()

	if got := e.c.VM("mybox"); got != vm {
		e.t.Errorf("VM is %s, want %s", got, vm)
	}

	b := e.found("mybox")
	if b.Status != status {
		e.t.Errorf("Find reports the box %q, want %q", b.Status, status)
	}

	if (b.VMID == "") != (vm == VMAbsent) {
		e.t.Errorf("Find reports VMID %q for a VM that is %s", b.VMID, vm)
	}

	return b
}

// operations are the operations that act on a box as it was found.
var operations = []struct {
	name string
	run  func(e *env, b *provider.Box) error
}{
	{"resuming Up", func(e *env, b *provider.Box) error { return e.p.Up(e.ctx, e.existing(b)) }},
	{"creating Up", func(e *env, b *provider.Box) error { return e.p.Up(e.ctx, e.create(b)) }},
	{"Down", func(e *env, b *provider.Box) error { return e.p.Down(e.ctx, e.existing(b)) }},
	{"DestroyVM", func(e *env, b *provider.Box) error { return e.p.DestroyVM(e.ctx, e.existing(b)) }},
	{"Delete", func(e *env, b *provider.Box) error { return e.p.Delete(e.ctx, e.existing(b)) }},
	{"CheckRebuild", func(e *env, b *provider.Box) error { return e.p.CheckRebuild(e.ctx, e.create(b)) }},
}

// testCreate covers creating a box: Find then finds it, up, with the profile
// it was created with.
func testCreate(e *env) {
	b := e.newBox("mybox")
	b.Instance = "dev-west"
	b.Network = provider.Network{Name: "office", Domain: "office.ts.net", ID: "netA"}
	e.mustUp(e.create(b))

	if b.Status != provider.StatusUp || b.VMID == "" {
		e.t.Errorf("Up left the box %q with VMID %q, want it up, with its VM's", b.Status, b.VMID)
	}

	found := e.expect(VMRunning, provider.StatusUp)
	if found.Network != b.Network {
		e.t.Fatal("discovery lost the box's tailnet")
	}

	if found.Instance != "dev-west" {
		e.t.Errorf("Find instance = %q, want dev-west", found.Instance)
	}

	e.visitBox("mybox", func(labels map[string]string) {
		if provider.NetworkOf(labels) != b.Network {
			e.t.Error("resource missing the tailnet labels")
		}

		if labels[provider.LabelProvider] != "dev-west" {
			e.t.Error("resource missing the provider instance label")
		}
	})

	if found.Name != "mybox" || found.Provider != e.p.Name() || found.Profile != "python" || found.VMID != b.VMID {
		e.t.Errorf("Find = %+v, want mybox of %s, with profile python and VMID %q", found, e.p.Name(), b.VMID)
	}

	if !e.hasResources("mybox") {
		e.t.Error("the box's resources are not labeled as the box's")
	}
}

// testFindTellsBoxesApart covers two boxes in one account: each is found by
// its own name, and List finds both, sorted.
func testFindTellsBoxesApart(e *env) {
	two, one := e.createdBox("two"), e.createdBox("one")

	if one.VMID == two.VMID {
		e.t.Errorf("both boxes have VM %q", one.VMID)
	}

	boxes, err := e.p.List(e.ctx, e.c.Config())
	if err != nil {
		e.t.Fatalf("List: %v", err)
	}

	var names []string

	for _, b := range boxes {
		names = append(names, b.Name)

		if b.Status != provider.StatusUp || b.Provider != e.p.Name() {
			e.t.Errorf("List reports %s as %q of %q, want up, of %s", b.Name, b.Status, b.Provider, e.p.Name())
		}
	}

	if !slices.Equal(names, []string{"one", "two"}) {
		e.t.Errorf("List = %v, want one and two", names)
	}
}

// testNoBox covers a box with no resources: Find finds nothing, and a
// resuming Up asks for a create, having changed nothing.
func testNoBox(e *env) {
	if b := e.find("mybox"); b != nil {
		e.t.Errorf("Find in an empty account = %+v", b)
	}

	if err := e.p.Up(e.ctx, e.existing(e.newBox("mybox"))); !errors.Is(err, provider.ErrNeedsCreate) {
		e.t.Errorf("resuming Up of a box that does not exist = %v, want ErrNeedsCreate", err)
	}

	if e.c.Writes() != 0 {
		e.t.Error("resuming a box that does not exist changed something in the cloud")
	}
}

// testDownAndResume covers stopping a box, which is safe to repeat, and
// starting it again, which needs no create request.
func testDownAndResume(e *env) {
	b := e.createdBox("mybox")

	e.mustDown(e.existing(b))

	if b.Status != provider.StatusDown {
		e.t.Errorf("Down left the box %q, want down", b.Status)
	}

	e.expect(VMStopped, provider.StatusDown)

	e.mustDown(e.existing(b))

	b = e.found("mybox")
	e.mustUp(e.existing(b))

	if b.Status != provider.StatusUp {
		e.t.Errorf("Up left the box %q, want up", b.Status)
	}

	e.expect(VMRunning, provider.StatusUp)
}

// testResumeRunning covers 'up' of a box that is running: it is left
// running, as it is.
func testResumeRunning(e *env) {
	b := e.createdBox("mybox")
	vm := b.VMID

	e.mustUp(e.existing(b))

	if found := e.expect(VMRunning, provider.StatusUp); found.VMID != vm || b.VMID != vm {
		e.t.Errorf("VMID = %q, found %q, want %q kept", b.VMID, found.VMID, vm)
	}
}

// testCreateAgain covers a create request for a box whose VM exists, as
// when a create is retried after its VM was made: the VM is resumed, not
// built again.
func testCreateAgain(e *env) {
	b := e.createdBox("mybox")
	vm := b.VMID

	e.c.StopVM(e.t, "mybox")

	b = e.found("mybox")
	e.mustUp(e.create(b))

	if found := e.expect(VMRunning, provider.StatusUp); found.VMID != vm {
		e.t.Errorf("VMID = %q, want %q: the VM was built again", found.VMID, vm)
	}
}

// testStoppedOutOfBand covers a VM stopped from the cloud's console: it is
// found stopped, stopping it again succeeds, and it can be started.
func testStoppedOutOfBand(e *env) {
	e.createdBox("mybox")
	e.c.StopVM(e.t, "mybox")

	b := e.expect(VMStopped, provider.StatusDown)

	e.mustDown(e.existing(b))
	e.mustUp(e.existing(b))
	e.expect(VMRunning, provider.StatusUp)
}

// testVMDeletedOutOfBand covers a VM deleted from the cloud's console. The
// rest of the box is there, and it is found incomplete: resuming asks for a
// create, which builds a new VM, and stopping or destroying it has nothing
// to do.
func testVMDeletedOutOfBand(e *env) {
	e.createdBox("mybox")
	e.c.DeleteVM(e.t, "mybox")

	b := e.expect(VMAbsent, provider.StatusIncomplete)

	writes := e.c.Writes()

	if err := e.p.Up(e.ctx, e.existing(b)); !errors.Is(err, provider.ErrNeedsCreate) {
		e.t.Fatalf("resuming Up: %v, want ErrNeedsCreate", err)
	}

	// A VM can disappear between a resume and the retry with a rejoin key.
	rejoin := e.existing(b)
	rejoin.RejoinKey = provider.NewSecret("test-key")

	if err := e.p.Up(e.ctx, rejoin); !errors.Is(err, provider.ErrNeedsCreate) {
		e.t.Fatalf("rejoining a missing VM: %v, want ErrNeedsCreate", err)
	}

	if e.c.Writes() != writes {
		e.t.Error("resuming a box without a VM changed something in the cloud")
	}

	e.mustDown(e.existing(b))
	e.mustDestroyVM(e.existing(b))

	e.mustUp(e.create(b))
	e.expect(VMRunning, provider.StatusUp)
}

// testDestroyAndRebuild covers 'up --recreate': the VM goes, the rest of the
// box stays, and a create request builds the VM again.
func testDestroyAndRebuild(e *env) {
	b := e.createdBox("mybox")

	e.mustDestroyVM(e.existing(b))

	if b.VMID != "" {
		e.t.Errorf("VMID = %q once the VM was destroyed, want it cleared", b.VMID)
	}

	e.expect(VMAbsent, provider.StatusIncomplete)

	e.mustDestroyVM(e.existing(b))

	if err := e.p.Up(e.ctx, e.existing(b)); !errors.Is(err, provider.ErrNeedsCreate) {
		e.t.Fatalf("resuming Up after DestroyVM: %v, want ErrNeedsCreate", err)
	}

	e.mustUp(e.create(b))
	e.expect(VMRunning, provider.StatusUp)
}

// testDelete covers deleting a box, which is safe to repeat.
func testDelete(e *env) {
	b := e.createdBox("mybox")

	e.mustDelete(e.existing(b))

	if e.hasResources("mybox") {
		e.t.Error("Delete left some of the box's resources")
	}

	if found := e.find("mybox"); found != nil {
		e.t.Errorf("Find after Delete = %+v", found)
	}

	e.mustDelete(e.existing(b))
}

// testIncompleteBox covers a box whose create was cut short, or whose VM was
// destroyed to rebuild it: it is stopped, as it is, and deleted, all of it.
func testIncompleteBox(e *env) {
	b := e.createdBox("mybox")
	e.mustDestroyVM(e.existing(b))

	b = e.found("mybox")

	writes := e.c.Writes()

	e.mustDown(e.existing(b))

	if e.c.Writes() != writes {
		e.t.Error("stopping a box without a VM changed something in the cloud")
	}

	e.mustDelete(e.existing(b))

	if e.hasResources("mybox") {
		e.t.Error("Delete left some of the incomplete box's resources")
	}
}

// testStaleBox covers a box found before its VM was deleted, and a new one
// made, as by another machine's 'codebox up'. Operations act on what Find
// found, and nothing found since: stopping or destroying the box as it was
// found leaves the new VM alone.
func testStaleBox(e *env) {
	stale := e.createdBox("mybox")

	e.c.DeleteVM(e.t, "mybox")
	e.mustUp(e.create(e.found("mybox")))

	vm := e.found("mybox").VMID

	_ = e.p.Down(e.ctx, e.existing(stale))      //nolint:errcheck // Either outcome; only the VM matters.
	_ = e.p.DestroyVM(e.ctx, e.existing(stale)) //nolint:errcheck // Either outcome; only the VM matters.

	if found := e.expect(VMRunning, provider.StatusUp); found.VMID != vm {
		e.t.Errorf("VMID = %q, want the new VM, %q, untouched", found.VMID, vm)
	}
}

// testNotOwnedRefused covers resources found as the box's that are no longer
// labeled as its own when an operation comes to act on them: the box's
// resources were deleted and their names taken by another box, or their
// labels changed. Acting on them would act on that other box, so every
// operation refuses, having changed nothing.
func testNotOwnedRefused(e *env) {
	b := e.createdBox("mybox")
	e.visitBox("mybox", func(labels map[string]string) { labels[provider.LabelBox] = "someone-else" })

	writes := e.c.Writes()

	for _, op := range operations {
		if err := op.run(e, b); !errors.Is(err, provider.ErrNotOwned) {
			e.t.Errorf("%s: error = %v, want ErrNotOwned", op.name, err)
		}
	}

	if e.c.Writes() != writes {
		e.t.Error("refused operations changed something in the cloud")
	}

	if e.c.VM("someone-else") != VMRunning {
		e.t.Error("another box's VM was stopped or deleted")
	}

	if found := e.find("mybox"); found != nil {
		e.t.Errorf("Find = %+v for a box whose resources are another's", found)
	}
}

// testLegacy covers a box an earlier codebox created, which kept a record of
// its resources on the machine that created it: Find refuses it, and List
// reports it.
func testLegacy(e *env) {
	e.createdBox("mybox")
	e.visitBox("mybox", func(labels map[string]string) {
		delete(labels, provider.LabelSchema)
		labels["codebox-key"] = "0123456789abcdef"
	})

	if b, err := e.p.Find(e.ctx, e.c.Config(), "mybox"); !errors.Is(err, provider.ErrConflict) {
		e.t.Errorf("Find = %+v, %v; want ErrConflict", b, err)
	}

	expectListed(e, "mybox", provider.StatusConflict)
}

func testUnknownSchema(e *env) {
	e.createdBox("mybox")

	writes := e.c.Writes()
	for _, schema := range []string{"2", "future"} {
		e.visitBox("mybox", func(labels map[string]string) { labels[provider.LabelSchema] = schema })

		if _, err := e.p.Find(e.ctx, e.c.Config(), "mybox"); !errors.Is(err, provider.ErrConflict) {
			e.t.Fatalf("Find with schema %s: %v, want conflict", schema, err)
		}

		expectListed(e, "mybox", provider.StatusConflict)
	}

	if e.c.Writes() != writes {
		e.t.Error("discovery changed a box with an unknown schema")
	}
}

// testConflict covers a box two VMs claim, as two machines creating it at
// once could leave it: which is the box's is not for codebox to guess, so
// Find refuses it, and List reports it.
func testConflict(e *env) {
	e.createdBox("mybox")
	e.c.Duplicate(e.t, "mybox")

	if b, err := e.p.Find(e.ctx, e.c.Config(), "mybox"); !errors.Is(err, provider.ErrConflict) {
		e.t.Errorf("Find = %+v, %v; want ErrConflict", b, err)
	}

	expectListed(e, "mybox", provider.StatusConflict)
}

// expectListed checks that List reports the box name, and with status.
func expectListed(e *env, name, status string) {
	e.t.Helper()

	boxes, err := e.p.List(e.ctx, e.c.Config())
	if err != nil {
		e.t.Fatalf("List: %v", err)
	}

	if len(boxes) != 1 || boxes[0].Name != name || boxes[0].Status != status {
		e.t.Errorf("List = %v, want %s, %s", boxes, name, status)
	}
}

// testOccupied covers a box whose create needs a name another resource has,
// such as one of a box of the same name in someone else's codebox: it is not
// the box's, and the create is refused before it changes anything.
func testOccupied(e *env) {
	if !e.c.Occupy("mybox") {
		e.t.Skip("the provider's creates need no fixed names")
	}

	writes := e.c.Writes()

	if err := e.p.Up(e.ctx, e.create(e.newBox("mybox"))); !errors.Is(err, provider.ErrForeign) {
		e.t.Errorf("Up = %v, want ErrForeign", err)
	}

	if e.c.Writes() != writes {
		e.t.Error("the refused create changed something in the cloud")
	}
}

// testCheckRebuild covers 'up --recreate' with settings the new VM cannot be
// created with. The rebuild destroys the VM before it creates the new one, so
// CheckRebuild must refuse such settings first, changing nothing -- and the
// create must refuse them too, before it changes anything.
func testCheckRebuild(e *env) {
	b := e.createdBox("mybox")
	writes := e.c.Writes()

	if err := e.p.CheckRebuild(e.ctx, e.create(b)); err != nil {
		e.t.Fatalf("CheckRebuild of the settings the box was created with: %v", err)
	}

	bad := e.create(b)
	bad.Create.Packages = []string{"bad package"}

	if err := e.p.CheckRebuild(e.ctx, bad); err == nil {
		e.t.Error("CheckRebuild accepted an invalid package")
	}

	invalid := e.c.InvalidRebuilds()
	if len(invalid) == 0 {
		e.t.Fatal("the fake cloud offers no invalid rebuild settings")
	}

	for name, cfg := range invalid {
		req := e.create(b)
		req.Config = cfg

		if err := e.p.CheckRebuild(e.ctx, req); err == nil {
			e.t.Errorf("CheckRebuild accepted %s", name)
		}
	}

	if e.c.Writes() != writes {
		e.t.Error("CheckRebuild changed something in the cloud")
	}

	e.mustDestroyVM(e.existing(b))

	writes = e.c.Writes()

	for name, cfg := range invalid {
		req := e.create(e.found("mybox"))
		req.Config = cfg

		if err := e.p.Up(e.ctx, req); err == nil {
			e.t.Errorf("Up created the VM with %s", name)
		}
	}

	if e.c.Writes() != writes {
		e.t.Error("a create with invalid settings changed something in the cloud before refusing them")
	}
}

// testVMIdentity covers what tells a box's VMs apart: a VM stopped and started
// is the same VM, and keeps its identity; one rebuilt, even with the same
// settings, is not, and gets a new one.
func testVMIdentity(e *env) {
	b := e.createdBox("mybox")

	first := b.VMID
	if first == "" {
		e.t.Fatal("Find reports no VMID for the box's VM")
	}

	e.mustDown(e.existing(b))
	e.mustUp(e.existing(e.found("mybox")))

	if found := e.found("mybox"); found.VMID != first {
		e.t.Errorf("VMID = %q after a stop and a start, want %q kept", found.VMID, first)
	}

	b = e.found("mybox")
	e.mustDestroyVM(e.existing(b))
	e.mustUp(e.create(b))

	if b.VMID == "" || b.VMID == first {
		e.t.Errorf("VMID = %q after a rebuild, want a new one, not %q", b.VMID, first)
	}

	if found := e.found("mybox"); found.VMID != b.VMID {
		e.t.Errorf("Find reports VMID %q for the rebuilt VM, want %q", found.VMID, b.VMID)
	}
}

// testProfile covers the profile a box was created with, which only its
// resources record: what survives of the box when its VM is destroyed still
// says it, and a rebuild with another profile records that one -- as soon
// as the VM is destroyed, so that a rebuild cut short there is finished with
// it, unless what survives cannot be relabeled (see ImmutableSurvivors).
func testProfile(e *env) {
	b := e.createdBox("mybox")

	e.mustDestroyVM(e.existing(b))

	if found := e.found("mybox"); found.Profile != "python" {
		e.t.Errorf("Find reports profile %q once the VM was destroyed, want python", found.Profile)
	}

	b = e.found("mybox")
	e.mustUp(e.create(b))

	// A rebuild destroys the VM and creates the new one with one request,
	// as 'up --recreate' does.
	b = e.found("mybox")
	b.Profile = "go"
	e.mustDestroyVM(e.existing(b))

	want := "go"
	if _, ok := e.c.(ImmutableSurvivors); ok {
		want = "python"
	}

	if found := e.found("mybox"); found.Profile != want {
		e.t.Errorf("Find reports profile %q once the VM was destroyed for a rebuild with go, want %s",
			found.Profile, want)
	}

	e.mustUp(e.create(b))

	if found := e.found("mybox"); found.Profile != "go" {
		e.t.Errorf("Find reports profile %q for the rebuilt box, want go", found.Profile)
	}
}
