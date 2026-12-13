// Package providertest is a conformance suite for provider.Provider
// implementations.
//
// Every provider must behave the same way in the situations the suite sets
// up: what a box's lifecycle does, and which resources an operation may act
// on. Each provider runs the suite against its own fake cloud,
// through a Harness its tests implement, so a policy is written down once and
// a provider that drifts from it fails.
package providertest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// Harness adapts a provider and its fake cloud to the suite.
type Harness interface {
	// New returns a provider wired to a fresh fake cloud, and that cloud.
	New(t *testing.T) (provider.Provider, Cloud)
}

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
// cloud's console would, never through the provider.
type Cloud interface {
	// Config returns the provider configuration a box is created with.
	Config() provider.Config

	// InvalidRebuilds returns configurations that a box created with Config
	// cannot be rebuilt with, by what is wrong with each.
	InvalidRebuilds() map[string]provider.Config

	// Writes returns how many requests that change something the provider
	// has sent so far.
	Writes() int

	// OnWrite makes the cloud call fn as each later request that changes
	// something arrives, before it acts on it, until it is called with nil.
	OnWrite(t *testing.T, fn func())

	// VM reports the state of the box's VM.
	VM(t *testing.T, box *state.Box) VMState

	// HasResources reports whether any cloud resource marked as created for
	// the box called name, with the key pair keyID, exists.
	HasResources(t *testing.T, name, keyID string) bool

	// StopVM stops the box's VM, as from the cloud's console.
	StopVM(t *testing.T, box *state.Box)

	// DeleteVM deletes the box's VM, leaving the rest of its resources.
	DeleteVM(t *testing.T, box *state.Box)

	// GiveToAnotherBox marks every resource the box's state records as the
	// resources of the box of the same name with the key pair keyID, or,
	// with keyID "", strips their marks, as if the box's resources had been
	// deleted and their names taken by another box's.
	GiveToAnotherBox(t *testing.T, box *state.Box, keyID string)

	// DeleteEverything deletes all of the box's resources, as if the box
	// were looked for with credentials for another account.
	DeleteEverything(t *testing.T, box *state.Box)
}

// Run runs the suite against the provider h builds.
func Run(t *testing.T, h Harness) {
	t.Helper()

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()

			p, c := h.New(t)
			sc.run(&env{t: t, ctx: context.Background(), p: p, c: c})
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
	{name: "a create saves what it records before it changes anything more", run: testCreateCheckpoints},
	{name: "a create stops when it cannot save what it records", run: testCreateCheckpointFails},
	{name: "create again resumes", run: testCreateAgain},
	{name: "down and resume", run: testDownAndResume},
	{name: "a VM stopped out of band", run: testStoppedOutOfBand},
	{name: "a VM deleted out of band", run: testVMDeletedOutOfBand},
	{name: "destroy the VM and rebuild it", run: testDestroyAndRebuild},
	{name: "delete", run: testDelete},
	{name: "delete finds unrecorded resources", run: testDeleteFindsUnrecorded},
	{name: "a request without the box's key identity is refused", run: testKeyIdentityRequired},
	{name: "resources recorded for the box that another box owns are refused", run: testNotOwnedRefused},
	{name: "none of the box's recorded resources found is refused", run: testNothingFoundRefused},
	{name: "every operation finds unrecorded resources", run: testUnrecordedFound},
	{name: "a box without a VM", run: testBoxWithoutVM},
	{name: "a box whose create made nothing", run: testNothingCreated},
	{name: "a box of the same name on another machine is left alone", run: testSameNameElsewhere},
	{name: "rebuild settings are checked before anything is destroyed", run: testCheckRebuild},
	{name: "the VM's identity changes when it is rebuilt", run: testVMIdentity},
}

// env is one scenario's provider and cloud.
type env struct {
	t   *testing.T
	ctx context.Context
	p   provider.Provider
	c   Cloud
}

// box is a box under test, with its own key pair.
type box struct {
	st    *state.Box
	pub   string
	keyID string
}

// newBox returns a box called name, with a fresh key pair, that has not been
// created yet.
func (e *env) newBox(name string) *box {
	e.t.Helper()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		e.t.Fatalf("generating key: %v", err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		e.t.Fatalf("converting key: %v", err)
	}

	b := &box{
		st: &state.Box{
			Name: name, Provider: e.p.Name(), Status: state.StatusProvisioning,
			SSHPort:   state.TailscaleSSHPort,
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		},
		pub: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
	}

	if b.keyID, err = provider.KeyID(b.pub); err != nil {
		e.t.Fatalf("KeyID: %v", err)
	}

	return b
}

// createdBox returns a box called "mybox" whose VM has been created.
func (e *env) createdBox() *box {
	e.t.Helper()

	b := e.newBox("mybox")
	e.mustUp(b.create(e))

	return b
}

// existing returns the request for acting on the box as it exists.
func (b *box) existing(e *env) provider.Request {
	return provider.Request{Box: b.st, Config: e.c.Config(), SSHPublicKey: b.pub, KeyID: b.keyID}
}

// create returns the request for creating the box's VM.
func (b *box) create(e *env) provider.Request {
	req := b.existing(e)
	req.UserData = provider.NewSecret("#cloud-config\n")
	req.TailscaleAuthKey = provider.NewSecret("tskey-auth-conformance")

	return req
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

// expectVM checks the state of the box's VM in the cloud and as recorded.
func (e *env) expectVM(b *box, want VMState) {
	e.t.Helper()

	if got := e.c.VM(e.t, b.st); got != want {
		e.t.Errorf("VM is %s, want %s", got, want)
	}

	switch want {
	case VMRunning:
		if b.st.Status != state.StatusUp {
			e.t.Errorf("box recorded as %q, want up", b.st.Status)
		}
	case VMStopped:
		if b.st.Status != state.StatusDown {
			e.t.Errorf("box recorded as %q, want down", b.st.Status)
		}
	}
}

// expectStatus checks what Status reports for the box.
func (e *env) expectStatus(b *box, want string) {
	e.t.Helper()

	if err := e.p.Status(e.ctx, b.existing(e)); err != nil {
		e.t.Fatalf("Status: %v", err)
	}

	if b.st.Status != want {
		e.t.Errorf("Status reported %q, want %q", b.st.Status, want)
	}
}

func testCreate(e *env) {
	b := e.createdBox()

	e.expectVM(b, VMRunning)
	e.expectStatus(b, state.StatusUp)

	if !e.c.HasResources(e.t, b.st.Name, b.keyID) {
		e.t.Error("the box's resources are not marked as created for its key pair")
	}

	if len(b.st.ProviderData) == 0 {
		e.t.Error("nothing was recorded about the box's resources")
	}
}

// testCreateCheckpoints covers a create killed outright (SIGKILL), which
// saves nothing on its way out: whatever is on disk then is all a later
// command has to find what the create made. So whenever the create changes
// something in the cloud, everything it has recorded so far -- the account
// it creates the box in, its resources' IDs -- has been saved through the
// request's Checkpoint, and all of it once Up returns. That holds for a
// rebuild too.
func testCreateCheckpoints(e *env) {
	for _, rebuild := range []bool{false, true} {
		b := e.newBox("checkpoints-" + strconv.FormatBool(rebuild))

		if rebuild {
			e.mustUp(b.create(e))
			e.mustDestroyVM(b.existing(e))
		}

		// The caller saved the box before calling Up.
		var (
			mu          sync.Mutex
			saved       = maps.Clone(b.st.ProviderData)
			checkpoints int
			unsaved     []string
		)

		req := b.create(e)
		req.Checkpoint = func() error {
			mu.Lock()
			defer mu.Unlock()

			saved = maps.Clone(b.st.ProviderData)
			checkpoints++

			return nil
		}

		e.c.OnWrite(e.t, func() {
			mu.Lock()
			defer mu.Unlock()

			if !maps.Equal(b.st.ProviderData, saved) {
				unsaved = append(unsaved, fmt.Sprintf("recorded %v, saved %v", b.st.ProviderData, saved))
			}
		})

		writes := e.c.Writes()
		err := e.p.Up(e.ctx, req)

		e.c.OnWrite(e.t, nil)

		if err != nil {
			e.t.Fatalf("Up (rebuild %v): %v", rebuild, err)
		}

		mu.Lock()

		for _, u := range unsaved {
			e.t.Errorf("rebuild %v: the create changed something in the cloud with what it recorded unsaved: %s",
				rebuild, u)
		}

		if checkpoints == 0 || e.c.Writes() == writes {
			e.t.Errorf("rebuild %v: the create saved the box %d times, over %d changes in the cloud; want both",
				rebuild, checkpoints, e.c.Writes()-writes)
		}

		if !maps.Equal(b.st.ProviderData, saved) {
			e.t.Errorf("rebuild %v: the create returned with %v recorded, but only %v saved",
				rebuild, b.st.ProviderData, saved)
		}

		mu.Unlock()
	}
}

// testCreateCheckpointFails covers a create whose Checkpoint fails, at each
// point the create calls it in turn: it stops there, with the failure, and
// changes nothing more in the cloud, whose changes would be unrecorded.
func testCreateCheckpointFails(e *env) {
	errCheckpoint := errors.New("injected checkpoint failure")

	for n := 1; ; n++ {
		if n > 20 {
			e.t.Fatal("the create saved the box more than 20 times")
		}

		b := e.newBox("checkpoint-" + strconv.Itoa(n))

		var calls, writesAtFailure int

		req := b.create(e)
		req.Checkpoint = func() error {
			calls++

			if calls < n {
				return nil
			}

			writesAtFailure = e.c.Writes()

			return errCheckpoint
		}

		err := e.p.Up(e.ctx, req)

		// The create saved the box fewer than n times, and finished.
		if calls < n {
			if err != nil {
				e.t.Fatalf("Up: %v", err)
			}

			if n == 1 {
				e.t.Error("the create never saved the box")
			}

			return
		}

		if !errors.Is(err, errCheckpoint) {
			e.t.Errorf("Up with checkpoint %d failing = %v, want the failure", n, err)
		}

		if calls != n {
			e.t.Errorf("Up saved the box %d more times after checkpoint %d failed", calls-n, n)
		}

		if e.c.Writes() != writesAtFailure {
			e.t.Errorf("Up changed something in the cloud after checkpoint %d failed", n)
		}
	}
}

// operation is something a provider does to a box's resources, called as
// the CLI calls it with req, the request for the box as it exists.
type operation struct {
	name string
	run  func(e *env, req provider.Request) error
}

// operations are every operation that acts on a box's resources.
var operations = []operation{
	{"resuming Up", func(e *env, req provider.Request) error { return e.p.Up(e.ctx, req) }},
	{"creating Up", func(e *env, req provider.Request) error {
		req.UserData = provider.NewSecret("#cloud-config\n")

		return e.p.Up(e.ctx, req)
	}},
	{"Down", func(e *env, req provider.Request) error { return e.p.Down(e.ctx, req) }},
	{"DestroyVM", func(e *env, req provider.Request) error { return e.p.DestroyVM(e.ctx, req) }},
	{"Delete", func(e *env, req provider.Request) error { return e.p.Delete(e.ctx, req) }},
	{"Status", func(e *env, req provider.Request) error { return e.p.Status(e.ctx, req) }},
}

// expectRefused runs every operation on the box with req, but those named in
// except, and checks that each fails with an error matching want, having
// changed nothing: in the cloud, or in the box's record.
func (e *env) expectRefused(b *box, req provider.Request, want error, except ...string) {
	e.t.Helper()

	writes := e.c.Writes()
	before := *b.st
	before.ProviderData = maps.Clone(b.st.ProviderData)

	for _, op := range operations {
		if slices.Contains(except, op.name) {
			continue
		}

		if err := op.run(e, req); !errors.Is(err, want) {
			e.t.Errorf("%s: error = %v, want %v", op.name, err, want)
		}
	}

	if e.c.Writes() != writes {
		e.t.Errorf("refused operations changed something in the cloud")
	}

	if b.st.Status != before.Status || b.st.IP != before.IP || !maps.Equal(b.st.ProviderData, before.ProviderData) {
		e.t.Errorf("refused operations changed the box's record to %+v, from %+v", b.st, &before)
	}
}

// testCreateAgain covers a create request for a box whose VM exists, as when
// a create is retried after its VM was made: the VM is resumed, not built
// again.
func testCreateAgain(e *env) {
	b := e.createdBox()
	e.c.StopVM(e.t, b.st)

	e.mustUp(b.create(e))
	e.expectVM(b, VMRunning)
}

// testDownAndResume covers stopping a box, which is safe to repeat, and
// starting it again, which needs no create request.
func testDownAndResume(e *env) {
	b := e.createdBox()

	e.mustDown(b.existing(e))
	e.expectVM(b, VMStopped)
	e.expectStatus(b, state.StatusDown)

	e.mustDown(b.existing(e))
	e.expectVM(b, VMStopped)

	e.mustUp(b.existing(e))
	e.expectVM(b, VMRunning)
}

// testStoppedOutOfBand covers a VM stopped from the cloud's console: it is
// reported stopped, stopping it again succeeds, and it can be started.
func testStoppedOutOfBand(e *env) {
	b := e.createdBox()
	e.c.StopVM(e.t, b.st)

	e.expectStatus(b, state.StatusDown)

	e.mustDown(b.existing(e))
	e.expectVM(b, VMStopped)

	e.mustUp(b.existing(e))
	e.expectVM(b, VMRunning)
}

// testVMDeletedOutOfBand covers a VM deleted from the cloud's console. The
// rest of the box is still there, so the box is in the right place and only
// its VM is gone: resuming asks for a create, which builds a new one, and
// stopping or destroying it has nothing to do.
func testVMDeletedOutOfBand(e *env) {
	b := e.createdBox()
	e.c.DeleteVM(e.t, b.st)

	writes := e.c.Writes()

	if err := e.p.Up(e.ctx, b.existing(e)); !errors.Is(err, provider.ErrNeedsCreate) {
		e.t.Fatalf("resuming Up: %v, want ErrNeedsCreate", err)
	}

	if e.c.Writes() != writes {
		e.t.Error("resuming a box without a VM changed something in the cloud")
	}

	e.mustDown(b.existing(e))

	if b.st.Status != state.StatusDown {
		e.t.Errorf("box recorded as %q after Down, want down", b.st.Status)
	}

	e.mustDestroyVM(b.existing(e))

	e.mustUp(b.create(e))
	e.expectVM(b, VMRunning)
}

// testDestroyAndRebuild covers 'up --recreate': the VM goes, the rest of the
// box stays, and a create request builds the VM again.
func testDestroyAndRebuild(e *env) {
	b := e.createdBox()

	e.mustDestroyVM(b.existing(e))
	e.expectVM(b, VMAbsent)

	if !e.c.HasResources(e.t, b.st.Name, b.keyID) {
		e.t.Error("DestroyVM deleted more than the VM")
	}

	e.mustDestroyVM(b.existing(e))

	if err := e.p.Up(e.ctx, b.existing(e)); !errors.Is(err, provider.ErrNeedsCreate) {
		e.t.Fatalf("resuming Up after DestroyVM: %v, want ErrNeedsCreate", err)
	}

	e.mustUp(b.create(e))
	e.expectVM(b, VMRunning)
}

// testDelete covers deleting a box, which is safe to repeat.
func testDelete(e *env) {
	b := e.createdBox()

	e.mustDelete(b.existing(e))
	e.expectVM(b, VMAbsent)

	if e.c.HasResources(e.t, b.st.Name, b.keyID) {
		e.t.Error("Delete left some of the box's resources")
	}

	e.mustDelete(b.existing(e))
}

// testDeleteFindsUnrecorded covers a create cut short by a forced exit, which
// saves none of what it made: Delete must still find the box's resources by
// what marks them as the box's, or they are left running and billed.
func testDeleteFindsUnrecorded(e *env) {
	b := e.createdBox()
	b.st.ProviderData = nil

	e.mustDelete(b.existing(e))

	if e.c.HasResources(e.t, b.st.Name, b.keyID) {
		e.t.Error("Delete left the box's unrecorded resources")
	}
}

// testKeyIdentityRequired covers a request that does not say which key pair
// the box has. The key is what tells the box's resources from those of a box
// of the same name on another machine; without it, any operation could act
// on that box's. Every operation refuses, before it changes anything.
func testKeyIdentityRequired(e *env) {
	b := e.createdBox()

	for _, keyID := range []string{"", "not-a-key-id"} {
		req := b.existing(e)
		req.KeyID = keyID

		e.expectRefused(b, req, provider.ErrNoKeyID)
	}

	e.expectVM(b, VMRunning)
}

// otherKeyID is the key ID of a box of the same name on another machine.
const otherKeyID = "0123456789abcdef"

// testNotOwnedRefused covers resources the box recorded that are no longer
// marked as its own: the box's resources were deleted and their names taken
// by a box of the same name on another machine, or their marks were
// removed. Acting on them would act on that other box -- start or stop its
// VM, delete it, open or close its firewall -- so every operation refuses,
// having changed nothing.
func testNotOwnedRefused(e *env) {
	for _, keyID := range []string{otherKeyID, ""} {
		b := e.newBox("mybox-" + strconv.Itoa(len(keyID)))
		e.mustUp(b.create(e))

		e.c.GiveToAnotherBox(e.t, b.st, keyID)

		e.expectRefused(b, b.existing(e), provider.ErrNotOwned)

		if keyID != "" && !e.c.HasResources(e.t, b.st.Name, keyID) {
			e.t.Error("another box's resources were deleted")
		}

		if e.c.VM(e.t, b.st) != VMRunning {
			e.t.Error("another box's VM was stopped or deleted")
		}
	}
}

// testNothingFoundRefused covers a box none of whose recorded resources
// exist, as when the provider's credentials are for another account. Taking
// that as the box being gone would create a duplicate VM, or forget one that
// is still running, so every operation refuses, having changed nothing --
// except a create, which is how the box is deliberately created afresh.
func testNothingFoundRefused(e *env) {
	b := e.createdBox()
	e.c.DeleteEverything(e.t, b.st)

	e.expectRefused(b, b.existing(e), provider.ErrNothingFound, "creating Up")

	e.mustUp(b.create(e))
	e.expectVM(b, VMRunning)

	if !e.c.HasResources(e.t, b.st.Name, b.keyID) {
		e.t.Error("the box was not created afresh")
	}

	e.mustDelete(b.existing(e))

	if e.c.HasResources(e.t, b.st.Name, b.keyID) {
		e.t.Error("the box created afresh was not recorded: Delete left some of it")
	}
}

// testUnrecordedFound covers a create cut short by a forced exit, which
// saves none of what it made. Every operation finds the box's resources by
// what marks them as the box's and records them: otherwise 'down' would
// report a running VM stopped, '--recreate' would leave the old VM in place,
// and 'up' could not find what it made.
func testUnrecordedFound(e *env) {
	forget := func(b *box) {
		b.st.ProviderData = nil
		b.st.Status = state.StatusProvisioning
	}

	resumed := e.newBox("resumed")
	e.mustUp(resumed.create(e))
	forget(resumed)

	writes := e.c.Writes()

	e.mustUp(resumed.existing(e))
	e.expectVM(resumed, VMRunning)

	if e.c.Writes() != writes {
		e.t.Error("resuming the running VM changed something in the cloud")
	}

	stopped := e.newBox("stopped")
	e.mustUp(stopped.create(e))
	forget(stopped)

	e.mustDown(stopped.existing(e))
	e.expectVM(stopped, VMStopped)

	destroyed := e.newBox("destroyed")
	e.mustUp(destroyed.create(e))
	forget(destroyed)

	e.mustDestroyVM(destroyed.existing(e))
	e.expectVM(destroyed, VMAbsent)

	e.mustUp(destroyed.create(e))
	e.expectVM(destroyed, VMRunning)

	listed := e.newBox("listed")
	e.mustUp(listed.create(e))

	forget(listed)

	e.expectStatus(listed, state.StatusUp)

	for _, b := range []*box{resumed, stopped, destroyed, listed} {
		if len(b.st.ProviderData) == 0 {
			e.t.Errorf("%s's resources were not recorded again", b.st.Name)
		}

		e.mustDelete(b.existing(e))

		if e.c.HasResources(e.t, b.st.Name, b.keyID) {
			e.t.Errorf("Delete left some of %s's resources", b.st.Name)
		}
	}
}

// testBoxWithoutVM covers a box whose VM was deleted out of band. Its status
// and its firewall, if it has one, are those of a VM it does not have, so each
// asks for the VM to be created.
func testBoxWithoutVM(e *env) {
	b := e.createdBox()

	e.c.DeleteVM(e.t, b.st)

	writes := e.c.Writes()
	asksForACreate := []string{"resuming Up", "Status"}

	for _, op := range operations {
		if !slices.Contains(asksForACreate, op.name) {
			continue
		}

		if err := op.run(e, b.existing(e)); !errors.Is(err, provider.ErrNeedsCreate) {
			e.t.Errorf("%s = %v, want ErrNeedsCreate", op.name, err)
		}
	}

	if e.c.Writes() != writes {
		e.t.Error("operations on a box without a VM changed something in the cloud")
	}
}

// testNothingCreated covers a box whose create failed before it made
// anything: there is nothing to stop, destroy or delete, which is not an
// error, and resuming it asks for a create.
func testNothingCreated(e *env) {
	b := e.newBox("mybox")

	e.mustDown(b.existing(e))
	e.mustDestroyVM(b.existing(e))

	if err := e.p.Up(e.ctx, b.existing(e)); !errors.Is(err, provider.ErrNeedsCreate) {
		e.t.Errorf("resuming Up = %v, want ErrNeedsCreate", err)
	}

	if err := e.p.Status(e.ctx, b.existing(e)); !errors.Is(err, provider.ErrNeedsCreate) {
		e.t.Errorf("Status = %v, want ErrNeedsCreate", err)
	}

	e.mustDelete(b.existing(e))

	if e.c.Writes() != 0 {
		e.t.Error("operations on a box with no resources changed something in the cloud")
	}
}

// testSameNameElsewhere covers a box with the name of another machine's box,
// whose resources have the names this box's would. They are not this box's,
// so this box has none: its create is refused rather than take them over,
// and the rest leave them alone, above all its VM.
func testSameNameElsewhere(e *env) {
	other := e.createdBox()
	b := e.newBox(other.st.Name)

	writes := e.c.Writes()

	if err := e.p.Up(e.ctx, b.create(e)); err == nil {
		e.t.Error("Up created the box among another box's resources")
	}

	if err := e.p.Up(e.ctx, b.existing(e)); !errors.Is(err, provider.ErrNeedsCreate) {
		e.t.Errorf("resuming Up = %v, want ErrNeedsCreate", err)
	}

	e.mustDown(b.existing(e))
	e.mustDestroyVM(b.existing(e))
	e.mustDelete(b.existing(e))

	if e.c.Writes() != writes {
		e.t.Error("operations on the box changed another box's resources")
	}

	e.expectVM(other, VMRunning)

	if !e.c.HasResources(e.t, other.st.Name, other.keyID) {
		e.t.Error("another box's resources were deleted")
	}
}

// testCheckRebuild covers 'up --recreate' with settings the new VM cannot be
// created with. The rebuild destroys the VM before it creates the new one, so
// CheckRebuild must refuse such settings first, changing nothing -- and the
// create must refuse them too, before it changes anything.
func testCheckRebuild(e *env) {
	b := e.createdBox()
	writes := e.c.Writes()

	if err := e.p.CheckRebuild(e.ctx, b.create(e)); err != nil {
		e.t.Fatalf("CheckRebuild of the settings the box was created with: %v", err)
	}

	invalid := e.c.InvalidRebuilds()
	if len(invalid) == 0 {
		e.t.Fatal("the harness offers no invalid rebuild settings")
	}

	for name, cfg := range invalid {
		req := b.create(e)
		req.Config = cfg

		if err := e.p.CheckRebuild(e.ctx, req); err == nil {
			e.t.Errorf("CheckRebuild accepted %s", name)
		}
	}

	if e.c.Writes() != writes {
		e.t.Error("CheckRebuild changed something in the cloud")
	}

	e.expectVM(b, VMRunning)
	e.mustDestroyVM(b.existing(e))

	writes = e.c.Writes()

	for name, cfg := range invalid {
		req := b.create(e)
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
// settings, is not, and gets a new one. Waiting for SSH relies on it, to
// tell whether the VM it reached is the one the box still has.
func testVMIdentity(e *env) {
	b := e.createdBox()

	first := b.st.VMID
	if first == "" {
		e.t.Fatal("the VM's identity was not recorded when it was created")
	}

	e.mustDown(b.existing(e))
	e.mustUp(b.existing(e))
	e.expectStatus(b, state.StatusUp)

	if b.st.VMID != first {
		e.t.Errorf("VMID = %q after a stop and a start, want %q kept", b.st.VMID, first)
	}

	e.mustDestroyVM(b.existing(e))

	if b.st.VMID != "" {
		e.t.Errorf("VMID = %q once the VM was destroyed, want it cleared", b.st.VMID)
	}

	e.mustUp(b.create(e))

	rebuilt := b.st.VMID
	if rebuilt == "" || rebuilt == first {
		e.t.Errorf("VMID = %q after a rebuild, want a new one, not %q", rebuilt, first)
	}

	// Found again when a forced exit left nothing recorded.
	b.st.VMID, b.st.ProviderData = "", nil

	e.mustUp(b.existing(e))

	if b.st.VMID != rebuilt {
		e.t.Errorf("VMID = %q for the VM found again, want %q", b.st.VMID, rebuilt)
	}
}
