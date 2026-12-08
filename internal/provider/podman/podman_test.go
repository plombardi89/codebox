package podman

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

const testAuthKey = "tskey-auth-test"

// newRequest returns the request that creates a tailnet box called mybox,
// with a fresh key pair and the profile packages python3.
func newRequest(t *testing.T) provider.Request {
	t.Helper()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	authorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	keyID, err := provider.KeyID(authorized)
	if err != nil {
		t.Fatal(err)
	}

	return provider.Request{
		Box:              &state.Box{Name: "mybox", Provider: Name, Network: state.NetworkTailscale},
		Config:           &Config{},
		SSHPublicKey:     authorized,
		KeyID:            keyID,
		UserData:         provider.NewSecret("#cloud-config\n"),
		TailscaleAuthKey: provider.NewSecret(testAuthKey),
		ExtraPackages:    []string{"python3"},
	}
}

// existing returns req as it acts on the box as it exists.
func existing(req provider.Request) provider.Request {
	req.UserData, req.TailscaleAuthKey, req.ExtraPackages = provider.Secret{}, provider.Secret{}, nil

	return req
}

// created returns a provider and its engine with the box req creates.
func created(t *testing.T, req provider.Request) (*podmanProvider, *fakeEngine) {
	t.Helper()

	p, e := newTestProvider()

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("creating Up: %v", err)
	}

	return p, e
}

// TestCreate_BuildsJoinsAndRecords: a box's image is built with its prompt
// and profile packages; its container mounts its volumes, has its tailnet
// name, and joins the tailnet with the auth key, which is given on standard
// input, not on the command line. What it made is recorded, on this machine,
// and the box has no public address.
func TestCreate_BuildsJoinsAndRecords(t *testing.T) {
	req := newRequest(t)
	_, e := created(t, req)

	st, n := req.Box, resourceNames("mybox", req.KeyID)

	if len(e.builds) != 1 || !strings.Contains(e.builds[0], "[codebox:mybox]") ||
		!strings.Contains(e.builds[0], "'python3'") {
		t.Errorf("built %q, want the box's prompt and profile packages", e.builds)
	}

	spec := e.uses[st.VMID]
	if spec.name != "codebox-mybox" || spec.hostname != "codebox-mybox" ||
		!slices.Equal(spec.mounts, []mount{{n.homeVolume, "/home/dev"}, {n.tailscaleVolume, "/var/lib/tailscale"}}) {
		t.Errorf("container created as %+v", spec)
	}

	if len(e.execs) != 1 {
		t.Fatalf("ran %d commands in the container, want the join", len(e.execs))
	}

	join := e.execs[0]
	if want := []string{"sh", "-c", joinScript, "join", "codebox-mybox"}; !slices.Equal(join.args, want) ||
		join.stdin != testAuthKey || join.id != st.VMID {
		t.Errorf("join ran %q in %s with %q on stdin", join.args, join.id, join.stdin)
	}

	want := map[string]string{
		KeyHost: testHost, KeyContainerID: st.VMID, KeyImage: n.image,
		KeyHomeVolume: n.homeVolume, KeyTailscaleVolume: n.tailscaleVolume,
	}

	for k, v := range want {
		if st.ProviderData[k] != v {
			t.Errorf("ProviderData[%s] = %q, want %q", k, st.ProviderData[k], v)
		}
	}

	if st.Status != state.StatusUp || st.IP != "" || st.Image != n.image {
		t.Errorf("box recorded as %q at %q from %q", st.Status, st.IP, st.Image)
	}
}

func TestJoinScript_KeepsTheKeyOffTheCommandLine(t *testing.T) {
	for _, want := range []string{
		"cat > " + authKeyPath, "--auth-key=file:" + authKeyPath, `--hostname="$1"`, "--ssh",
		"--accept-dns=false", "rm -f " + authKeyPath,
	} {
		if !strings.Contains(joinScript, want) {
			t.Errorf("join script has no %q", want)
		}
	}
}

// TestCreate_AContainerThatCannotJoinIsKept: a container that cannot join the
// tailnet is kept, with whatever is on it. The next 'up' finds it not on the
// tailnet, asks for an auth key, and joins the same container with it.
func TestCreate_AContainerThatCannotJoinIsKept(t *testing.T) {
	p, e := newTestProvider()
	e.fail["exec"] = errFake
	e.execOutput = "backend error: invalid key: unable to validate API key\n"

	req := newRequest(t)
	st := req.Box

	err := p.Up(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), "invalid key") || !strings.Contains(err.Error(), "codebox up mybox") {
		t.Fatalf("Up = %v, want the join's failure, and how to try again", err)
	}

	id := st.ProviderData[KeyContainerID]
	if _, ok := e.containers[id]; !ok || st.VMID != id {
		t.Fatalf("the container is gone, or not recorded (%q)", id)
	}

	delete(e.fail, "exec")

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsJoin) {
		t.Fatalf("resuming Up = %v, want ErrNeedsJoin", err)
	}

	if err := p.Up(t.Context(), withKey(existing(req))); err != nil {
		t.Fatalf("resuming Up with a key: %v", err)
	}

	if st.VMID != id || !e.joined[id] || st.Status != state.StatusUp {
		t.Errorf("container %s, joined %v, box %q; want the same one, on the tailnet, up", st.VMID, e.joined[id], st.Status)
	}
}

// withKey returns req with an auth key, as the CLI calls Up again after
// provider.ErrNeedsJoin.
func withKey(req provider.Request) provider.Request {
	req.TailscaleAuthKey = provider.NewSecret(testAuthKey)

	return req
}

// TestCreate_AFailedJoinNeverReportsTheKey: what a failed join reports is
// the box's own, and the key is cut from it, should anything have repeated
// it.
func TestCreate_AFailedJoinNeverReportsTheKey(t *testing.T) {
	p, e := newTestProvider()
	e.fail["exec"] = fmt.Errorf("podman exec: exit status 1: bad key %s", testAuthKey)
	e.execOutput = "backend error: invalid key " + testAuthKey + "\n"

	err := p.Up(t.Context(), newRequest(t))
	if err == nil || strings.Contains(err.Error(), testAuthKey) || !strings.Contains(err.Error(), "invalid key [REDACTED]") {
		t.Errorf("Up = %v, want the failure without the key", err)
	}

	// A key with a newline, as from 'export TAILSCALE_AUTHKEY=$(cat file)',
	// repeated at the end of what podman reported, which it trims.
	p, e = newTestProvider()
	e.fail["exec"] = fmt.Errorf("podman exec: exit status 1: bad key %s", testAuthKey)

	req := newRequest(t)
	req.TailscaleAuthKey = provider.NewSecret(testAuthKey + "\n")

	if err := p.Up(t.Context(), req); err == nil || strings.Contains(err.Error(), testAuthKey) {
		t.Errorf("Up = %v, want the failure without the key", err)
	}
}

// TestRefusesABoxOnAnotherMachine: a box's container and volumes are on the
// machine that created it, where alone it can be acted on. Elsewhere every
// operation refuses, saying where it runs, and changes nothing.
func TestRefusesABoxOnAnotherMachine(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)

	req.Box.ProviderData[KeyHost] = "laptop"
	writes := e.writeCount()

	for name, op := range map[string]func() error{
		"resuming Up":  func() error { return p.Up(t.Context(), existing(req)) },
		"creating Up":  func() error { return p.Up(t.Context(), req) },
		"Down":         func() error { return p.Down(t.Context(), existing(req)) },
		"DestroyVM":    func() error { return p.DestroyVM(t.Context(), existing(req)) },
		"Delete":       func() error { return p.Delete(t.Context(), existing(req)) },
		"Status":       func() error { return p.Status(t.Context(), existing(req)) },
		"CheckRebuild": func() error { return p.CheckRebuild(t.Context(), req) },
	} {
		err := op()
		if !errors.Is(err, provider.ErrOtherMachine) || !strings.Contains(err.Error(), "laptop") ||
			!strings.Contains(err.Error(), testHost) {
			t.Errorf("%s = %v, want ErrOtherMachine, naming both machines", name, err)
		}
	}

	if e.writeCount() != writes {
		t.Error("refused operations changed something")
	}

	p.hostname = func() (string, error) { return "", errFake }

	if err := p.Down(t.Context(), existing(req)); !errors.Is(err, errFake) {
		t.Errorf("Down with no name for this machine = %v, want the failure", err)
	}
}

// TestCreate_Refusals: a podman box is reached only over the tailnet, so it
// cannot be created without an auth key, or for its public address, and its
// profile packages must be package names. Each is refused before anything
// is made, by CheckRebuild as by a create.
func TestCreate_Refusals(t *testing.T) {
	for name, change := range map[string]func(*provider.Request){
		"no auth key":         func(r *provider.Request) { r.TailscaleAuthKey = provider.Secret{} },
		"a public box":        func(r *provider.Request) { r.Box.Network = state.NetworkPublic },
		"a bad package":       func(r *provider.Request) { r.ExtraPackages = []string{"$(id)"} },
		"another's settings":  func(r *provider.Request) { r.Config = struct{}{} },
		"a box of the name's": func(r *provider.Request) {},
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()

			if name == "a box of the name's" {
				if err := p.Up(t.Context(), newRequest(t)); err != nil {
					t.Fatal(err)
				}
			}

			req := newRequest(t)
			change(&req)

			writes := e.writeCount()

			if err := p.CheckRebuild(t.Context(), req); err == nil {
				t.Error("CheckRebuild accepted it")
			}

			if err := p.Up(t.Context(), req); err == nil {
				t.Error("Up created it")
			}

			if e.writeCount() != writes {
				t.Error("a refused create changed something")
			}
		})
	}
}

// TestRebuild_LeavesTheTailnetAndReplacesTheImage: a rebuild takes a running
// box off the tailnet before its container goes, so that the name is free
// for the new one, and the new image replaces the old, which is removed.
// Neither failing stops the rebuild.
func TestRebuild_LeavesTheTailnetAndReplacesTheImage(t *testing.T) {
	for _, failing := range []bool{false, true} {
		req := newRequest(t)
		p, e := created(t, req)
		first := e.imageLocked(req.Box.ProviderData[KeyImage]).id

		if failing {
			e.fail["exec"] = errFake
		}

		if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
			t.Fatalf("DestroyVM (failing %v): %v", failing, err)
		}

		if last := e.execs[len(e.execs)-1]; !slices.Equal(last.args, []string{"tailscale", "logout"}) {
			t.Errorf("last ran %q, want the box to leave the tailnet", last.args)
		}

		delete(e.fail, "exec")

		if failing {
			e.fail["removeImage"] = errFake
		}

		if err := p.Up(t.Context(), req); err != nil {
			t.Fatalf("rebuilding Up (failing %v): %v", failing, err)
		}

		_, kept := e.images[first]
		if kept != failing || len(e.images) != 2-boolInt(!failing) {
			t.Errorf("failing %v: the first image kept %v, %d images", failing, kept, len(e.images))
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}

	return 0
}

// TestEngineFailures: podman failing at any step fails the operation, with
// what failed.
func TestEngineFailures(t *testing.T) {
	create := func(p *podmanProvider, req provider.Request) error { return p.Up(t.Context(), req) }
	resume := func(p *podmanProvider, req provider.Request) error { return p.Up(t.Context(), existing(req)) }
	down := func(p *podmanProvider, req provider.Request) error { return p.Down(t.Context(), existing(req)) }
	destroy := func(p *podmanProvider, req provider.Request) error { return p.DestroyVM(t.Context(), existing(req)) }
	remove := func(p *podmanProvider, req provider.Request) error { return p.Delete(t.Context(), existing(req)) }

	for _, tt := range []struct {
		op, want string
		// exists is set for a failure on a box that has been created, and
		// before is what is done to it first; nil for nothing.
		exists bool
		before func(p *podmanProvider, req provider.Request) error
		run    func(p *podmanProvider, req provider.Request) error
	}{
		{"build", "building the box's image", false, nil, create},
		{"createVolume", "creating volume", false, nil, create},
		{"createContainer", "creating container", false, nil, create},
		{"start", "starting container", false, nil, create},
		{"container", "looking up container", false, nil, create},
		{"start", "starting container", true, down, resume},
		{"stop", "stopping container", true, nil, down},
		{"removeContainer", "removing container", true, nil, destroy},
		{"removeVolume", "removing volume", true, nil, destroy},
		{"removeImage", "removing image", true, nil, remove},
	} {
		p, e := newTestProvider()
		req := newRequest(t)

		if tt.exists {
			if err := p.Up(t.Context(), req); err != nil {
				t.Fatal(err)
			}
		}

		if tt.before != nil {
			if err := tt.before(p, req); err != nil {
				t.Fatal(err)
			}
		}

		e.fail[tt.op] = errFake

		if err := tt.run(p, req); !errors.Is(err, errFake) || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s failing: %v, want %q and the failure", tt.op, err, tt.want)
		}
	}
}

func TestStatus(t *testing.T) {
	for status, want := range map[string]string{
		"running": state.StatusUp, "exited": state.StatusDown, "created": state.StatusDown,
		"stopped": state.StatusDown, "paused": state.StatusUnknown,
	} {
		req := newRequest(t)
		p, e := created(t, req)
		e.containers[req.Box.VMID].status = status

		if err := p.Status(t.Context(), existing(req)); err != nil || req.Box.Status != want {
			t.Errorf("a container %s: Status = %v, box %q; want %q", status, err, req.Box.Status, want)
		}
	}
}

func TestNew(t *testing.T) {
	p := New(slog.New(slog.DiscardHandler))

	pp, ok := p.(*podmanProvider)
	if !ok || p.Name() != "podman" || !pp.UsesTailscaleSSH() || !pp.ProvisionsBoxes() || pp.getenv == nil {
		t.Fatalf("New = %T named %q", p, p.Name())
	}

	if _, ok := pp.engine.(*podmanCLI); !ok {
		t.Errorf("engine = %T, want podman", pp.engine)
	}

	fs := pflag.NewFlagSet("up", pflag.ContinueOnError)
	p.RegisterFlags(fs)

	if fs.HasFlags() {
		t.Error("the podman provider has flags")
	}

	if cfg, err := p.ParseConfig(fs); err != nil || cfg == nil {
		t.Errorf("ParseConfig = %v, %v", cfg, err)
	}
}

// TestUp_AContainerNotOnTheTailnetJoinsAgain: a container not on the
// tailnet -- its create stopped before it joined, or Tailscale removed its
// machine while it was stopped -- is joined again, with whatever is on it:
// 'up' asks for an auth key, removing nothing, and joins the same container
// with it.
func TestUp_AContainerNotOnTheTailnetJoinsAgain(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, p *podmanProvider, e *fakeEngine, req provider.Request){
		"its create stopped before it joined": func(t *testing.T, p *podmanProvider, e *fakeEngine, req provider.Request) {
			t.Helper()

			e.fail["start"] = errFake

			if err := p.Up(t.Context(), req); !errors.Is(err, errFake) {
				t.Fatalf("creating Up = %v, want the failed start", err)
			}

			delete(e.fail, "start")
		},
		"its machine was removed from the tailnet": func(t *testing.T, p *podmanProvider, e *fakeEngine, req provider.Request) {
			t.Helper()

			if err := p.Up(t.Context(), req); err != nil {
				t.Fatal(err)
			}

			if err := p.Down(t.Context(), existing(req)); err != nil {
				t.Fatal(err)
			}

			clear(e.joined)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()
			req := newRequest(t)
			setup(t, p, e, req)

			st := req.Box
			id := st.ProviderData[KeyContainerID]

			if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsJoin) {
				t.Fatalf("resuming Up = %v, want ErrNeedsJoin", err)
			}

			if _, ok := e.containers[id]; !ok || st.ProviderData[KeyContainerID] != id {
				t.Fatal("the container was removed, or forgotten")
			}

			if err := p.Up(t.Context(), withKey(existing(req))); err != nil {
				t.Fatalf("resuming Up with a key: %v", err)
			}

			if st.VMID != id || !e.joined[id] || st.Status != state.StatusUp {
				t.Errorf("container %s, joined %v, box %q; want the same one, on the tailnet, up",
					st.VMID, e.joined[id], st.Status)
			}
		})
	}
}

// TestUp_ACreateAgainOfAContainerNotOnTheTailnet: a create request finds
// such a container too, and joins it with its key.
func TestUp_ACreateAgainOfAContainerNotOnTheTailnet(t *testing.T) {
	p, e := newTestProvider()
	req := newRequest(t)
	e.fail["start"] = errFake

	if err := p.Up(t.Context(), req); !errors.Is(err, errFake) {
		t.Fatalf("creating Up = %v, want the failed start", err)
	}

	delete(e.fail, "start")

	first := req.Box.VMID

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("creating Up again: %v", err)
	}

	if req.Box.VMID != first || !e.joined[first] || len(e.containers) != 1 {
		t.Errorf("container %s of %d, joined %v; want the same one, on the tailnet",
			req.Box.VMID, len(e.containers), e.joined[first])
	}
}

// TestUp_WhatTailscaleReports: a box is up once Tailscale on it is on the
// tailnet; one stopped is joined again, as one never joined is. One whose
// machine awaits approval, or whose Tailscale says anything else, is not up,
// and the error says so; nothing is removed.
func TestUp_WhatTailscaleReports(t *testing.T) {
	for login, want := range map[string]string{
		"Running":          "",
		"Stopped":          "must join it again",
		"NeedsMachineAuth": "approved in the Tailscale admin console",
		"Starting":         "reports Starting",
	} {
		req := newRequest(t)
		p, e := created(t, req)
		e.states[req.Box.VMID] = login

		err := p.Up(t.Context(), existing(req))
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: Up = %v, want %q", login, err, want)
		}

		if len(e.containers) != 1 {
			t.Errorf("%s: the container was removed", login)
		}
	}
}

func TestUp_TailscaleStateUnknown(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)
	e.fail["loginState"] = errFake

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, errFake) ||
		!strings.Contains(err.Error(), "on the tailnet") {
		t.Errorf("resuming Up = %v, want the failure to find out", err)
	}

	if len(e.containers) != 1 {
		t.Error("the container was removed")
	}
}

// TestCreate_OnlyWithRootlessPodmanHere: a box's container is made only by a
// podman that runs it rootless, as a box needs, and on this machine, which
// its state records -- but on macOS, where podman runs containers in a VM of
// its own, a podman machine, its default connection. Any other is refused,
// before anything is made, by a create as by CheckRebuild, as is podman
// pointed elsewhere by its environment.
func TestCreate_OnlyWithRootlessPodmanHere(t *testing.T) {
	machine := []connection{{name: "podman-machine-default", isDefault: true, isMachine: true}}

	for _, tt := range []struct {
		name      string
		how       engineInfo
		machineVM bool
		conns     []connection
		env       string
		refused   bool
	}{
		{name: "rootless, local", how: engineInfo{rootless: true}},
		{name: "rootful", how: engineInfo{rootless: false}, refused: true},
		{name: "a service elsewhere", how: engineInfo{rootless: true, remote: true}, refused: true},
		{name: "CONTAINER_HOST", how: engineInfo{rootless: true}, env: "CONTAINER_HOST", refused: true},
		{
			name: "a podman machine on macOS", how: engineInfo{rootless: true, remote: true}, machineVM: true,
			conns: machine,
		},
		{
			name: "CONTAINER_CONNECTION on macOS", how: engineInfo{rootless: true, remote: true}, machineVM: true,
			conns: machine, env: "CONTAINER_CONNECTION", refused: true,
		},
		{
			name: "a service elsewhere on macOS", how: engineInfo{rootless: true, remote: true}, machineVM: true,
			conns: []connection{
				{name: "podman-machine-default", isMachine: true},
				{name: "server", isDefault: true},
			},
			refused: true,
		},
		{
			name: "no default connection on macOS", how: engineInfo{rootless: true, remote: true}, machineVM: true,
			refused: true,
		},
		{
			name: "a rootful podman machine", how: engineInfo{rootless: false, remote: true}, machineVM: true,
			conns: machine, refused: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, e := newTestProvider()
			p.machineVM = tt.machineVM
			p.getenv = func(name string) string {
				if name == tt.env {
					return "ssh://elsewhere"
				}

				return ""
			}
			e.how, e.conns = tt.how, tt.conns

			req := newRequest(t)

			for op, err := range map[string]error{
				"CheckRebuild": p.CheckRebuild(t.Context(), req),
				"creating Up":  p.Up(t.Context(), req),
			} {
				if refused := errors.Is(err, errEngine); refused != tt.refused || (!refused && err != nil) {
					t.Errorf("%s = %v, want refused: %v", op, err, tt.refused)
				}
			}

			if tt.refused && e.writeCount() != 0 {
				t.Errorf("%d changes made by a refused create", e.writeCount())
			}
		})
	}

	p, e := newTestProvider()
	e.fail["info"] = errFake

	if err := p.Up(t.Context(), newRequest(t)); !errors.Is(err, errFake) {
		t.Errorf("Up with podman not saying how it runs containers = %v, want the failure", err)
	}
}

// TestEveryOperationChecksPodman: podman is checked before every operation
// acts on a box, not only before a create: one that has become rootful, or
// is pointed elsewhere, since the box was made is refused.
func TestEveryOperationChecksPodman(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)
	e.how = engineInfo{rootless: false}

	writes := e.writeCount()

	for name, err := range map[string]error{
		"resuming Up": p.Up(t.Context(), existing(req)),
		"Down":        p.Down(t.Context(), existing(req)),
		"DestroyVM":   p.DestroyVM(t.Context(), existing(req)),
		"Delete":      p.Delete(t.Context(), existing(req)),
		"Status":      p.Status(t.Context(), existing(req)),
	} {
		if !errors.Is(err, errEngine) {
			t.Errorf("%s = %v, want errEngine", name, err)
		}
	}

	if e.writeCount() != writes {
		t.Error("a refused operation changed something")
	}
}

// TestRebuild_RefusesWhatWouldStopIt: a rebuild removes the box's container
// and volumes before it creates the new ones, so what would make the create
// fail -- another container holding the name the box's needs, a volume a
// container besides the box's uses -- is refused first, by CheckRebuild,
// with nothing removed, and by DestroyVM and Delete themselves.
func TestRebuild_RefusesWhatWouldStopIt(t *testing.T) {
	for name, tt := range map[string]struct {
		setup func(t *testing.T, e *fakeEngine, st *state.Box)
		want  error
		// destroys is set when DestroyVM and Delete refuse too.
		destroys bool
	}{
		"another container holds the box's name": {
			setup: func(t *testing.T, e *fakeEngine, st *state.Box) {
				t.Helper()

				e.containers[st.VMID].name = "renamed"
				e.containers["intruder"] = &container{id: "intruder", name: "codebox-mybox", status: "running"}
			},
		},
		"another container uses the box's volume": {
			setup: func(t *testing.T, e *fakeEngine, st *state.Box) {
				t.Helper()

				e.uses["intruder"] = containerSpec{mounts: []mount{{st.ProviderData[KeyTailscaleVolume], "/x"}}}
			},
			want:     errVolumeInUse,
			destroys: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			req := newRequest(t)
			p, e := created(t, req)
			tt.setup(t, e, req.Box)

			writes := e.writeCount()

			err := p.CheckRebuild(t.Context(), req)
			if err == nil || (tt.want != nil && !errors.Is(err, tt.want)) {
				t.Errorf("CheckRebuild = %v, want it refused", err)
			}

			if tt.destroys {
				if err := p.DestroyVM(t.Context(), existing(req)); !errors.Is(err, tt.want) {
					t.Errorf("DestroyVM = %v, want %v", err, tt.want)
				}

				if err := p.Delete(t.Context(), existing(req)); !errors.Is(err, tt.want) {
					t.Errorf("Delete = %v, want %v", err, tt.want)
				}
			}

			if e.writeCount() != writes || len(e.volumes) != 2 {
				t.Errorf("%d changes, %d volumes left; want nothing removed", e.writeCount()-writes, len(e.volumes))
			}
		})
	}
}

// TestCheckRebuild_ABoxWithNothingLeft: a rebuild of a box none of whose
// resources exist creates it afresh, as 'up --recreate' promises, and
// CheckRebuild says so; it changes nothing of the box's state.
func TestCheckRebuild_ABoxWithNothingLeft(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)

	clear(e.containers)
	clear(e.uses)
	clear(e.volumes)
	clear(e.images)
	clear(e.nets)

	before := maps.Clone(req.Box.ProviderData)

	if err := p.CheckRebuild(t.Context(), req); err != nil {
		t.Errorf("CheckRebuild = %v, want the box created afresh", err)
	}

	if !maps.Equal(req.Box.ProviderData, before) {
		t.Errorf("CheckRebuild changed the box's records to %v, from %v", req.Box.ProviderData, before)
	}
}

// TestOwnership_OnlyWhatCodeboxMadeIsTheBoxs: a container made from the
// box's image by anything else has the box's labels, its image's, but is
// not the box's: it is neither recorded nor removed, and holds the name the
// box's container needs. The image it uses is not removed from under it:
// 'rm' fails, naming it, until it is gone. An image of the box's tag that
// is not the box's is not replaced.
func TestOwnership_OnlyWhatCodeboxMadeIsTheBoxs(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)
	st := req.Box

	if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
		t.Fatal(err)
	}

	// 'podman run --name codebox-mybox <the box's image>'.
	lookalike, err := e.createContainer(t.Context(), containerSpec{name: "codebox-mybox", image: st.ProviderData[KeyImage]})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.start(t.Context(), lookalike); err != nil {
		t.Fatal(err)
	}

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Errorf("resuming Up = %v, want ErrNeedsCreate: the look-alike is not the box's", err)
	}

	if err := p.Up(t.Context(), req); err == nil || !strings.Contains(err.Error(), "container codebox-mybox") {
		t.Errorf("creating Up = %v, want the name refused", err)
	}

	tag := st.ProviderData[KeyImage]

	if err := p.Delete(t.Context(), existing(req)); err == nil || !strings.Contains(err.Error(), "image "+tag) {
		t.Errorf("Delete = %v, want the image in use named", err)
	}

	if _, ok := e.containers[lookalike]; !ok || st.ProviderData[KeyContainerID] != "" {
		t.Error("the look-alike was taken for the box's, or removed")
	}

	if err := e.removeContainer(t.Context(), lookalike); err != nil {
		t.Fatal(err)
	}

	if err := p.Delete(t.Context(), existing(req)); err != nil || e.imageLocked(tag) != nil {
		t.Errorf("Delete once the look-alike is gone = %v, image left: %v", err, e.imageLocked(tag) != nil)
	}

	other := newRequest(t)
	other.Box.Name = "other"
	tag = resourceNames("other", other.KeyID).image
	e.images["stranger"] = &fakeImage{image: image{id: "stranger"}, tags: []string{tag}}

	if err := p.Up(t.Context(), other); err == nil || !strings.Contains(err.Error(), "image "+tag) {
		t.Errorf("creating Up over another image of the box's tag = %v, want it refused", err)
	}
}

// TestCreate_AVolumeRemovedMeanwhileIsNotMounted: podman makes a volume a
// container mounts that does not exist, unlabeled. One removed while the
// box is created would be: the new container goes, before it is started or
// given a key, and the box is not left on a volume that is not its own.
func TestCreate_AVolumeRemovedMeanwhileIsNotMounted(t *testing.T) {
	p, e := newTestProvider()
	req := newRequest(t)
	home := resourceNames("mybox", req.KeyID).homeVolume

	e.onWrite = func() {
		e.mu.Lock()
		defer e.mu.Unlock()

		// As the container is created, after both volumes.
		if len(e.volumes) == 2 && len(e.containers) == 0 {
			delete(e.volumes, home)
		}
	}

	err := p.Up(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), "podman volume rm "+home) {
		t.Fatalf("Up = %v, want the volume named, and how to remove it", err)
	}

	if len(e.containers) != 0 || len(e.execs) != 0 || req.Box.ProviderData[KeyContainerID] != "" {
		t.Error("the container was kept, or given the key")
	}

	// As the error says: the volume is removed, and 'codebox up' run again,
	// which finds no container, and creates one.
	e.onWrite = nil

	if err := e.removeVolume(t.Context(), home); err != nil {
		t.Fatal(err)
	}

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Fatalf("resuming Up = %v, want ErrNeedsCreate", err)
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("Up again: %v", err)
	}

	if v := e.volumes[home]; v == nil || !provider.OwnedBy(v.labels, "mybox", req.KeyID) {
		t.Errorf("home volume %+v, want the box's", v)
	}
}

// goneOnceMounted is an engine on which a volume, name, is gone once a
// container has been made.
type goneOnceMounted struct {
	*fakeEngine

	name string
}

func (g goneOnceMounted) volume(ctx context.Context, name string) (*volume, error) {
	g.mu.Lock()
	made := len(g.containers) > 0
	g.mu.Unlock()

	if made && name == g.name {
		return nil, nil
	}

	return g.fakeEngine.volume(ctx, name)
}

// TestCreate_AVolumeGoneMeanwhile: a volume the new container mounts that
// is gone is not the box's either: the container goes, and the error says
// to run 'codebox up' again, with nothing to remove.
func TestCreate_AVolumeGoneMeanwhile(t *testing.T) {
	p, e := newTestProvider()
	req := newRequest(t)
	home := resourceNames("mybox", req.KeyID).homeVolume
	p.engine = goneOnceMounted{fakeEngine: e, name: home}

	err := p.Up(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), home+", which box \"mybox\"'s new container mounts, is gone") ||
		strings.Contains(err.Error(), "podman volume rm") {
		t.Fatalf("Up = %v, want the volume reported gone, with nothing to remove", err)
	}

	if len(e.containers) != 0 || len(e.execs) != 0 {
		t.Error("the container was kept, or given the key")
	}
}

// TestCreate_FromTheImageBuilt: the box's container is made from the image
// codebox built, by its ID, though the tag has been moved to another since.
func TestCreate_FromTheImageBuilt(t *testing.T) {
	p, e := newTestProvider()
	req := newRequest(t)

	e.onWrite = func() {
		e.mu.Lock()
		defer e.mu.Unlock()

		// After both volumes, as the container is created.
		if len(e.volumes) == 2 && len(e.containers) == 0 && e.images["other"] == nil {
			tag := resourceNames("mybox", req.KeyID).image

			for _, img := range e.images {
				img.tags = slices.DeleteFunc(img.tags, func(t string) bool { return t == tag })
			}

			e.images["other"] = &fakeImage{image: image{id: "other"}, tags: []string{tag}}
		}
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if got, want := e.uses[req.Box.VMID].image, req.Box.ProviderData[KeyImageID]; got != want || got == "other" {
		t.Errorf("container made from image %q, want %q, the one built", got, want)
	}
}

// TestStart_TheNetworkIsCheckedAfresh: podman attaches a container to its
// network by name. One that another took since the box's network was
// checked -- as the image was built, or while the box was stopped -- is
// refused before the container is started, whether it is the box's or not.
func TestStart_TheNetworkIsCheckedAfresh(t *testing.T) {
	for name, replace := range map[string]func(n *network){
		"by a plain bridge":           func(n *network) { n.labels, n.routes = nil, nil },
		"by one of the box's, unsafe": func(n *network) { n.routes = nil },
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()
			req := newRequest(t)
			netName := resourceNames("mybox", req.KeyID).network

			e.onWrite = func() {
				e.mu.Lock()
				defer e.mu.Unlock()

				// As the container is made, long after the network was
				// checked.
				if len(e.volumes) == 2 && len(e.containers) == 0 {
					replace(e.nets[netName])
				}
			}

			err := p.Up(t.Context(), req)
			if !errors.Is(err, provider.ErrNotOwned) && !errors.Is(err, errUnsafeNetwork) {
				t.Errorf("creating Up = %v, want the network refused", err)
			}

			for _, c := range e.containers {
				if c.running() || len(e.execs) != 0 {
					t.Error("the container was started, or given the key")
				}
			}
		})
	}

	// A stopped box's network that is gone is not started without it.
	req := newRequest(t)
	p, e := created(t, req)

	if err := p.Down(t.Context(), existing(req)); err != nil {
		t.Fatal(err)
	}

	delete(e.nets, req.Box.ProviderData[KeyNetwork])

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, errUnsafeNetwork) ||
		e.containers[req.Box.VMID].running() {
		t.Errorf("resuming Up = %v, want the box refused, the container not started", err)
	}
}

// TestOwnership_ACommittedSnapshotIsNotTheBoxs: 'podman commit' of the box's
// container makes an image with its labels, and a container made from it
// has them too. One that holds the name once the box's recorded container is
// gone is not the box's: it is neither resumed nor removed.
func TestOwnership_ACommittedSnapshotIsNotTheBoxs(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)
	st := req.Box

	original := e.containers[st.VMID]
	e.images["snapshot"] = &fakeImage{image: image{id: "snapshot", labels: maps.Clone(original.labels)}}

	// 'podman stop', 'podman rm', and 'podman run --name codebox-mybox snapshot'.
	if err := e.removeContainer(t.Context(), st.VMID); err != nil {
		t.Fatal(err)
	}

	snapshot, err := e.createContainer(t.Context(), containerSpec{name: "codebox-mybox", image: "snapshot"})
	if err != nil {
		t.Fatal(err)
	}

	// 'codebox up': the box's container is gone, and its record dropped;
	// the create that follows finds the name held.
	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Errorf("resuming Up = %v, want ErrNeedsCreate: the snapshot is not the box's", err)
	}

	if err := p.Up(t.Context(), req); err == nil || !strings.Contains(err.Error(), "container codebox-mybox") {
		t.Errorf("creating Up = %v, want the name refused", err)
	}

	if err := p.Delete(t.Context(), existing(req)); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if c, ok := e.containers[snapshot]; !ok || c.running() || st.ProviderData[KeyContainerID] == snapshot {
		t.Error("the snapshot was taken for the box's: started, recorded or removed")
	}
}

// TestRebuild_AReplacedImageTaggedSinceIsKept: an image a rebuild replaced
// that has a tag of its own -- a backup the user made -- is kept, not
// removed by its ID, and no longer recorded for removal.
func TestRebuild_AReplacedImageTaggedSinceIsKept(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)

	old := e.imageLocked(req.Box.ProviderData[KeyImage])
	old.tags = append(old.tags, "localhost/backup:1")

	if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
		t.Fatal(err)
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("rebuilding Up: %v", err)
	}

	if e.images[old.id] == nil || !slices.Equal(e.images[old.id].tags, []string{"localhost/backup:1"}) {
		t.Errorf("the backup was removed, or lost its tag: %+v", e.images[old.id])
	}

	if got := req.Box.ProviderData[KeyPreviousImages]; got != "" {
		t.Errorf("previous images recorded as %q, want none", got)
	}
}

// TestRebuild_ThePreviousImagesAreRemovedLater: an image a rebuild replaced
// that could not be removed then is recorded, with any another rebuild
// could not remove, and removed by the next try, 'rm' at the latest.
func TestRebuild_ThePreviousImagesAreRemovedLater(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)

	var replaced []string

	e.fail["removeImage"] = errFake

	for range 2 {
		replaced = append(replaced, e.imageLocked(req.Box.ProviderData[KeyImage]).id)

		if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
			t.Fatal(err)
		}

		if err := p.Up(t.Context(), req); err != nil {
			t.Fatalf("rebuilding Up: %v", err)
		}
	}

	if got := strings.Fields(req.Box.ProviderData[KeyPreviousImages]); !slices.Equal(got, replaced) {
		t.Fatalf("previous images recorded as %q, want %q", got, replaced)
	}

	delete(e.fail, "removeImage")

	if err := p.Delete(t.Context(), existing(req)); err != nil {
		t.Fatal(err)
	}

	if len(e.images) != 0 || req.Box.ProviderData[KeyPreviousImages] != "" {
		t.Errorf("%d images left, previous recorded %q; want none", len(e.images), req.Box.ProviderData[KeyPreviousImages])
	}
}

// TestRebuild_CutShortAfterTheBuild: a rebuild killed once the new image
// is built, before it is recorded, leaves the box with its tag on an image
// whose ID it has not recorded. That is its own, not refused as one built
// from it, and the next create replaces it; 'rm' removes every image.
func TestRebuild_CutShortAfterTheBuild(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)

	if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
		t.Fatal(err)
	}

	errKilled := errors.New("killed")
	saved := maps.Clone(req.Box.ProviderData)

	req.Checkpoint = func() error {
		if len(e.builds) == 2 && req.Box.ProviderData[KeyImageID] != "" {
			return errKilled
		}

		saved = maps.Clone(req.Box.ProviderData)

		return nil
	}

	if err := p.Up(t.Context(), req); !errors.Is(err, errKilled) {
		t.Fatalf("rebuilding Up = %v, want it killed", err)
	}

	// What the next command finds: the box as last saved.
	req.Box.ProviderData, req.Checkpoint = saved, nil

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Errorf("resuming Up = %v, want ErrNeedsCreate", err)
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("creating Up: %v", err)
	}

	if err := p.Delete(t.Context(), existing(req)); err != nil {
		t.Fatal(err)
	}

	if len(e.images) != 0 {
		t.Errorf("%d images left; want none", len(e.images))
	}
}

// TestImage_OnlyTheOneCodeboxBuilt: an image built from the box's, and
// tagged as it was, has the box's labels, its parent's, but is not the
// image codebox built: it is refused, and neither replaced nor removed.
func TestImage_OnlyTheOneCodeboxBuilt(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)

	tag := req.Box.ProviderData[KeyImage]
	built := e.imageLocked(tag)

	if req.Box.ProviderData[KeyImageID] != built.id {
		t.Fatalf("image ID recorded as %q, want %q", req.Box.ProviderData[KeyImageID], built.id)
	}

	// 'podman build -t <the box's tag>' of 'FROM <the box's tag>'.
	built.tags = nil
	e.images["derived"] = &fakeImage{image: image{id: "derived", labels: maps.Clone(built.labels)}, tags: []string{tag}}

	for name, err := range map[string]error{
		"resuming Up": p.Up(t.Context(), existing(req)),
		"Delete":      p.Delete(t.Context(), existing(req)),
	} {
		if !errors.Is(err, provider.ErrNotOwned) {
			t.Errorf("%s = %v, want ErrNotOwned", name, err)
		}
	}

	if e.images["derived"] == nil {
		t.Error("the derived image was removed")
	}
}

// TestPaused: podman neither starts nor stops a paused container. 'up'
// unpauses the box's; 'down' unpauses it, then stops it.
func TestPaused(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)
	id := req.Box.VMID

	e.containers[id].status = "paused"

	if err := p.Down(t.Context(), existing(req)); err != nil || e.containers[id].status != "exited" {
		t.Errorf("Down = %v, container %s; want it stopped", err, e.containers[id].status)
	}

	e.containers[id].status = "paused"

	if err := p.Up(t.Context(), existing(req)); err != nil || e.containers[id].status != "running" {
		t.Errorf("Up = %v, container %s; want it running", err, e.containers[id].status)
	}

	e.containers[id].status = "paused"
	e.fail["unpause"] = errFake

	if err := p.Down(t.Context(), existing(req)); !errors.Is(err, errFake) || req.Box.Status == state.StatusDown {
		t.Errorf("Down = %v, box %q; want the failure, and the box not recorded down", err, req.Box.Status)
	}
}

// TestDelete_AnImageBuildLeftovers: an image whose own removal took, but not
// that of an image it was built from, which a container a build cut short
// left holds, does not stop 'rm': the box's image is gone, and the rest of
// it is removed.
func TestDelete_AnImageBuildLeftovers(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)
	e.parentsKept = true

	if err := p.Delete(t.Context(), existing(req)); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if len(e.images) != 0 || len(e.nets) != 0 || req.Box.ProviderData[KeyImage] != "" ||
		req.Box.ProviderData[KeyNetwork] != "" {
		t.Errorf("images %d, networks %d, recorded %v; want all of the box gone", len(e.images), len(e.nets),
			req.Box.ProviderData)
	}
}
