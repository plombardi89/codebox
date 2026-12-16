package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// writeProfiles seeds empty profiles, which are valid.
func writeProfiles(t *testing.T, env *testEnv, names ...string) {
	t.Helper()

	for _, name := range names {
		writeProfile(t, env, name, "")
	}
}

// writeProfile seeds a profile.
func writeProfile(t *testing.T, env *testEnv, name, content string) {
	t.Helper()

	dir := filepath.Join(env.dataDir, "profiles")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("creating profiles directory: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(content), 0o600); err != nil {
		t.Fatalf("writing profile: %v", err)
	}
}

// hugeProfile seeds the profile "huge", whose packages do not fit a cloud's
// limit on a cloud-init document's size.
func hugeProfile(t *testing.T, env *testEnv) {
	t.Helper()

	var profile strings.Builder

	profile.WriteString("packages:\n")

	for i := range cloudinit.MaxUserDataBytes / 16 {
		fmt.Fprintf(&profile, "  - package-%06d\n", i)
	}

	writeProfile(t, env, "huge", profile.String())
}

// TestUp_Resume starts a stopped box as it was created. Starting a VM needs
// no Tailscale auth key.
func TestUp_Resume(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", "")
	env.tailnet.fail(tailnet.ErrNotRunning)

	found := env.provider.addBox("mybox", provider.StatusDown)

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if len(env.provider.upRequests) != 1 || env.provider.upRequests[0].Create != nil ||
		env.provider.upRequests[0].Box.VMID != found.VMID {
		t.Error("resume did not call Up with a plain resume request, of the box as found")
	}

	if got := env.provider.box("mybox"); got.Status != provider.StatusUp || got.VMID != found.VMID {
		t.Errorf("box = %+v, want its VM up", got)
	}

	if env.tailnet.reads != 0 {
		t.Error("resuming with --wait 0 should not need the local tailnet")
	}
}

func TestUp_ChecksTheSSHDirectoryOnlyWhenRecordingTheMachine(t *testing.T) {
	for _, args := range [][]string{{"up", "mybox"}, {"up", "mybox", "--recreate", "--yes"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			env := newTestEnv(t)
			env.dataDir = filepath.Join(env.dataDir, "pct%d")

			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			if slices.Contains(args, "--recreate") {
				env.provider.addBox("mybox", provider.StatusUp)
			}

			if err := env.run(append(args, "--wait", "50ms")...); err == nil || !strings.Contains(err.Error(), "--data-dir") {
				t.Errorf("got %v, want the invalid SSH path reported", err)
			}

			if len(env.provider.upRequests)+len(env.provider.destroyRequests) != 0 {
				t.Fatal("the invalid path was discovered only after changing the box")
			}

			if err := env.run(append(args, "--wait", "0")...); err != nil {
				t.Fatalf("up --wait 0: %v", err)
			}
		})
	}
}

func TestUp_MissingConfigurationMattersOnlyForTheSelectedProvider(t *testing.T) {
	defaultCloud, other := newFakeProvider("hetzner"), newFakeProvider("podman")
	defaultCloud.notConfigured = true
	env := newTestEnvWith(t, defaultCloud, other)
	t.Setenv("TAILSCALE_AUTHKEY", "")

	if err := env.run("up", "mybox", "--wait", "0"); !errors.Is(err, provider.ErrNotConfigured) || !strings.Contains(err.Error(), "hetzner") {
		t.Fatalf("got %v, want the missing provider configuration before asking for a join key", err)
	}

	if len(defaultCloud.upRequests) != 0 || env.tailnet.reads != 0 {
		t.Fatal("attempted creation with an unconfigured provider")
	}

	other.addBox("mybox", provider.StatusDown)

	if err := env.run("up", "mybox", "--wait", "0"); err != nil || len(other.upRequests) != 1 {
		t.Errorf("up = %v, want to resume the existing box on the other provider", err)
	}
}

// TestUp_ResumesARunningBox: the provider is asked even of a box that is
// running, as it is what starts a VM in a transient state, and makes sure a
// podman box is on the tailnet.
func TestUp_ResumesARunningBox(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusUp)

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if len(env.provider.upRequests) != 1 {
		t.Errorf("Up called %d times, want once", len(env.provider.upRequests))
	}
}

// TestUp_ResumeChecksCreateOnlyFlags: a flag that applies only when a box is
// created is accepted on resume if it asks for what the box already has --
// so a create can be retried as it was typed -- and refused with a pointer
// to --recreate otherwise.
func TestUp_ResumeChecksCreateOnlyFlags(t *testing.T) {
	for name, tt := range map[string]struct {
		profile     string
		flags       []string
		wantRefused bool
	}{
		"a different --profile":   {flags: []string{"--profile", "python"}, wantRefused: true},
		"the box's own --profile": {profile: "python", flags: []string{"--profile", "python"}},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)

			env.provider.addBox("mybox", provider.StatusDown)
			env.provider.boxes["mybox"].Profile = tt.profile

			err := env.run(append([]string{"up", "mybox", "--wait", "0"}, tt.flags...)...)

			switch {
			case !tt.wantRefused && err != nil:
				t.Errorf("up %v: %v", tt.flags, err)
			case tt.wantRefused && (err == nil || !strings.Contains(err.Error(), "--recreate")):
				t.Errorf("up %v: error = %v, want it refused with a pointer to --recreate", tt.flags, err)
			case tt.wantRefused && len(env.provider.upRequests) != 0:
				t.Errorf("up %v called the provider", tt.flags)
			}
		})
	}
}

// TestUp_ResumeRecreatesAMissingVM covers a VM deleted after the box was
// found: the provider asks for a create request, which needs the auth key
// only then, and is made with what the box was created with.
func TestUp_ResumeRecreatesAMissingVM(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeProfiles(t, env, "python")

	env.provider.addBox("mybox", provider.StatusUp)
	env.provider.boxes["mybox"].Profile = "python"
	env.provider.loseVM = true

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if len(env.provider.upRequests) != 2 {
		t.Fatalf("Up called %d times, want a resume then a create", len(env.provider.upRequests))
	}

	if req := env.provider.upRequests[1]; req.Create == nil || req.Box.Profile != "python" {
		t.Errorf("the second Up = %+v, want a create, with the box's profile", req.Box)
	}
}

func TestUp_MissingVMWithoutAnAuthKeyExplains(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", "")
	env.provider.addBox("mybox", provider.StatusUp)
	env.provider.loseVM = true

	err := env.run("up", "mybox", "--wait", "0")
	if err == nil || !strings.Contains(err.Error(), "TAILSCALE_AUTHKEY") {
		t.Errorf("error = %v, want it to explain the key is needed", err)
	}
}

// TestUp_FinishesAnIncompleteBox covers a box with no VM: one whose create
// was cut short, or whose VM was destroyed for a rebuild that was. Its VM is
// created with the profile the box records, unless --profile chooses
// another, and the machines the tailnet had with its hostname before are
// not taken for its new one.
func TestUp_FinishesAnIncompleteBox(t *testing.T) {
	for name, tt := range map[string]struct {
		flags []string
		want  string
	}{
		"as it was created": {want: "python"},
		"with --profile":    {flags: []string{"--profile", "go"}, want: "go"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
			writeProfiles(t, env, "python", "go")

			env.provider.addBox("mybox", provider.StatusIncomplete)
			env.provider.boxes["mybox"].Profile = "python"

			// The machine of the VM that was destroyed is still online
			// when the new one joins.
			env.tailnet.add(boxPeer("mybox", "old"))
			srv := env.joinsOnCreate(t, "new")

			if err := env.run(append([]string{"up", "mybox", "--wait", "5s"}, tt.flags...)...); err != nil {
				t.Fatalf("up: %v", err)
			}

			if len(env.provider.upRequests) != 1 || env.provider.upRequests[0].Create == nil {
				t.Fatalf("Up requests = %d, want one create", len(env.provider.upRequests))
			}

			if got := env.provider.box("mybox"); got.Profile != tt.want || got.Status != provider.StatusUp {
				t.Errorf("box = %+v, want it up, with profile %s", got, tt.want)
			}

			if !asReady(srv.Commands()) || !strings.Contains(env.out.String(), "Host:     127.0.0.1") {
				t.Errorf("up waited on %v, and printed %q; want the new machine", srv.Commands(), env.out)
			}
		})
	}
}

// TestUp_RecreateRequiresConfirmation guards the disk: --recreate destroys
// the VM and everything on it.
func TestUp_RecreateRequiresConfirmation(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	env.provider.addBox("mybox", provider.StatusUp)

	err := env.run("up", "mybox", "--recreate", "--wait", "0")
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("error = %v, want a refusal asking for --yes", err)
	}

	if len(env.provider.destroyRequests) != 0 {
		t.Error("the VM was destroyed without confirmation")
	}
}

// TestUp_RecreateWithYes builds a new VM with fresh cloud-init, and the
// profile --profile chooses, which what survives of the box records as soon
// as its old VM is destroyed.
func TestUp_RecreateWithYes(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeProfiles(t, env, "go")

	old := env.provider.addBox("mybox", provider.StatusUp)

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0", "--profile", "go"); err != nil {
		t.Fatalf("up --recreate --yes: %v", err)
	}

	if len(env.provider.destroyRequests) != 1 || len(env.provider.upRequests) != 1 {
		t.Fatalf("destroy=%d up=%d, want one of each", len(env.provider.destroyRequests), len(env.provider.upRequests))
	}

	if req := env.provider.destroyRequests[0]; req.Box.Profile != "go" || req.Box.Resources["group"] != "mybox" {
		t.Errorf("DestroyVM was given %+v, want the box as found, rebuilt with profile go", req.Box)
	}

	if env.provider.upRequests[0].Create == nil {
		t.Error("the rebuilt VM got no creation inputs")
	}

	if got := env.provider.box("mybox"); got.VMID == old.VMID || got.Profile != "go" {
		t.Errorf("box = %+v, want a new VM, with profile go", got)
	}
}

// TestUp_AnEmptyProfileIsNone: an explicit --profile= asks for no profile:
// refused for a box with one, which says to add --recreate, and, with it,
// the box is rebuilt with none, rather than the one it had.
func TestUp_AnEmptyProfileIsNone(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	env.provider.addBox("mybox", provider.StatusUp)
	env.provider.boxes["mybox"].Profile = "python"

	err := env.run("up", "mybox", "--wait", "0", "--profile=")
	if err == nil || !strings.Contains(err.Error(), "add --recreate") || len(env.provider.upRequests) != 0 {
		t.Fatalf("up --profile= = %v, want it refused, saying to add --recreate", err)
	}

	if err := env.run("up", "mybox", "--wait", "0", "--profile=", "--recreate", "--yes"); err != nil {
		t.Fatalf("up --profile= --recreate: %v", err)
	}

	if got := env.provider.box("mybox"); got.Profile != "" {
		t.Errorf("box profile = %q, want none", got.Profile)
	}
}

// TestUp_RecreateValidatesBeforeDestroying guards the disk: anything that
// would fail the rebuild fails before the VM is destroyed.
func TestUp_RecreateValidatesBeforeDestroying(t *testing.T) {
	for name, tt := range map[string]struct {
		setup   func(t *testing.T, env *testEnv) []string
		wantErr string
	}{
		"missing auth key": {wantErr: "TAILSCALE_AUTHKEY", setup: func(t *testing.T, _ *testEnv) []string {
			t.Setenv("TAILSCALE_AUTHKEY", "")

			return nil
		}},
		"missing profile": {wantErr: "nosuchprofile", setup: func(*testing.T, *testEnv) []string {
			return []string{"--profile", "nosuchprofile"}
		}},
		"invalid profile name": {wantErr: "invalid profile name", setup: func(*testing.T, *testEnv) []string {
			return []string{"--profile", "../x"}
		}},
		"invalid --wait": {wantErr: "--wait", setup: func(*testing.T, *testEnv) []string {
			return []string{"--wait", "soon"}
		}},
		"the provider would refuse the rebuild": {wantErr: "region", setup: func(_ *testing.T, env *testEnv) []string {
			env.provider.rebuildErr = errors.New("the box cannot move to another region")

			return nil
		}},
		"the box's resources are not its own": {wantErr: "codebox ls", setup: func(_ *testing.T, env *testEnv) []string {
			env.provider.rebuildErr = fmt.Errorf("the group is another box's: %w", provider.ErrNotOwned)

			return nil
		}},
		"the tailnet cannot be read": {wantErr: "tailnet", setup: func(_ *testing.T, env *testEnv) []string {
			env.tailnet.fail(tailnet.ErrNotRunning)

			return nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
			env.provider.addBox("mybox", provider.StatusUp)

			extra := tt.setup(t, env)

			err := env.run(append([]string{"up", "mybox", "--recreate", "--yes", "--wait", "0"}, extra...)...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("up --recreate error = %v, want one mentioning %q", err, tt.wantErr)
			}

			if len(env.provider.destroyRequests) != 0 || len(env.provider.upRequests) != 0 {
				t.Error("the VM was destroyed before the inputs were validated")
			}
		})
	}
}

// TestUp_FailedRecreateKeepsTheVM: a VM that could not be destroyed is not
// replaced: no second VM is created beside it.
func TestUp_FailedRecreateKeepsTheVM(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	old := env.provider.addBox("mybox", provider.StatusUp)
	env.provider.destroyErr = errFakeProvider

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0"); !errors.Is(err, errFakeProvider) {
		t.Fatalf("up --recreate error = %v, want the DestroyVM failure", err)
	}

	if len(env.provider.upRequests) != 0 || env.provider.box("mybox").VMID != old.VMID {
		t.Error("a VM was created although the old one could not be destroyed")
	}
}

// TestUp_RecreateAsksTheProviderAboutTheNewVM: the provider sees the very
// request the new VM will be created with.
func TestUp_RecreateAsksTheProviderAboutTheNewVM(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	env.provider.addBox("mybox", provider.StatusUp)

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0"); err != nil {
		t.Fatalf("up --recreate: %v", err)
	}

	if len(env.provider.rebuildRequests) != 1 || env.provider.rebuildRequests[0].Create == nil {
		t.Fatalf("CheckRebuild requests = %+v, want the create request", env.provider.rebuildRequests)
	}

	if got, want := env.provider.rebuildRequests[0].Create, env.provider.upRequests[0].Create; got != want {
		t.Error("CheckRebuild was given a different request from the one the VM was created with")
	}
}

// TestUp_NewBox creates a box, which needs an auth key: it is reached over
// the tailnet alone. A refused create writes nothing in the data directory.
func TestUp_NewBox(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", "")

	if err := env.run("up", "newbox", "--wait", "0"); err == nil || !strings.Contains(err.Error(), "TAILSCALE_AUTHKEY") {
		t.Fatalf("up without an auth key = %v, want it refused, naming TAILSCALE_AUTHKEY", err)
	}

	if entries, _ := os.ReadDir(env.dataDir); len(entries) != 0 || len(env.provider.upRequests) != 0 {
		t.Errorf("a refused create left %v, and called the provider %d times", entries, len(env.provider.upRequests))
	}

	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeProfiles(t, env, "python")

	if err := env.run("up", "newbox", "--wait", "0", "--profile", "python"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if got := env.provider.box("newbox"); got == nil || got.Status != provider.StatusUp || got.Profile != "python" {
		t.Errorf("box = %+v, want it up, with profile python", got)
	}

	if !strings.Contains(env.out.String(), "Status:   up") {
		t.Errorf("summary = %q, want the box up", env.out)
	}
}

func TestUp_RedirectedProgress(t *testing.T) {
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	for _, verbose := range []bool{false, true} {
		env := newTestEnv(t)
		env.provider.onCreate = func(req provider.Request) error {
			req.Step("Creating network")

			return nil
		}

		args := []string{"up", "mybox", "--wait", "0"}
		if verbose {
			args = append(args, "--verbose")
		}

		if err := env.run(args...); err != nil {
			t.Fatal(err)
		}

		if out := env.out.String(); out != "Name:     mybox\nProvider: hetzner\nStatus:   up\nHost:     -\n" {
			t.Errorf("unexpected redirected result %q", out)
		}

		steps := env.errOut.String()
		if strings.ContainsAny(steps, "\r\x1b") || strings.Contains(steps, testAuthKey) ||
			!strings.Contains(steps, "Creating network") || strings.Contains(steps, "Waiting for SSH") ||
			strings.Contains(steps, "calling provider.Up") != verbose || strings.Contains(steps, "Creating mybox") == verbose {
			t.Error("unexpected redirected progress or diagnostics", args)
		}
	}
}

// TestUp_PassesTheAuthKeyThrough: codebox treats the key as opaque and hands
// it to the box.
func TestUp_PassesTheAuthKeyThrough(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	if err := env.run("up", "newbox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if in := env.provider.upRequests[0].Create; in == nil || in.AuthKey.Reveal() != testAuthKey {
		t.Error("the creation inputs do not carry the auth key")
	}
}

// TestUp_CreatesWithTheProviderChosen: a box no provider has is created with
// --provider, once each has been asked, and with hetzner without it.
func TestUp_CreatesWithTheProviderChosen(t *testing.T) {
	hetzner, podman := newFakeProvider("hetzner"), newFakeProvider("podman")
	env := newTestEnvWith(t, hetzner, podman)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	if err := env.run("up", "one", "--wait", "0", "--provider", "podman", "--podman-size", "large"); err != nil {
		t.Fatalf("up --provider podman: %v", err)
	}

	if err := env.run("up", "two", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if podman.box("one") == nil || hetzner.box("two") == nil || len(hetzner.findCalls) != 2 {
		t.Fatalf("podman has one: %v; hetzner has two: %v, asked %d times; want both, each provider asked of "+
			"each", podman.box("one") != nil, hetzner.box("two") != nil, len(hetzner.findCalls))
	}

	for p, want := range map[*fakeProvider]string{podman: "large", hetzner: "small"} {
		if cfg, ok := p.upRequests[0].Config.(*fakeConfig); !ok || cfg.size != want {
			t.Errorf("%s received config %+v, want size %s", p.Name(), cfg, want)
		}
	}
}

// TestUp_CreatesWhileAProviderCouldNotBeSearchedOnlyWhereItIsTold: a
// provider that could not be asked may have the box, and a create elsewhere
// would make two, so none is made -- unless --provider says where it is to
// be, and that provider could be searched.
func TestUp_CreatesWhileAProviderCouldNotBeSearchedOnlyWhereItIsTold(t *testing.T) {
	hetzner, podman := newFakeProvider("hetzner"), newFakeProvider("podman")
	env := newTestEnvWith(t, hetzner, podman)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	podman.findErr = errFakeProvider

	for _, args := range [][]string{{"up", "mybox", "--wait", "0"}, {"up", "mybox", "--wait", "0", "--provider", "podman"}} {
		err := env.run(args...)
		if !errors.Is(err, errNotSearched) || !errors.Is(err, errFakeProvider) || !strings.Contains(err.Error(), "--provider") {
			t.Errorf("%v = %v, want it refused, saying podman could not be searched, and what to pass", args, err)
		}
	}

	if len(hetzner.upRequests)+len(podman.upRequests) != 0 {
		t.Fatal("a box was created")
	}

	if err := env.run("up", "mybox", "--wait", "0", "--provider", "hetzner"); err != nil {
		t.Fatalf("up --provider hetzner: %v", err)
	}

	if hetzner.box("mybox") == nil {
		t.Error("up --provider hetzner did not create the box")
	}
}

// TestUp_RefusesANameTheTailnetHas: a machine on the tailnet with the
// hostname of a box no provider here has is a box this machine cannot see
// -- another account's, or one deleted whose machine was not removed -- so
// none is created, unless --new says to; and the machine is not then taken
// for the new box's.
func TestUp_RefusesANameTheTailnetHas(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	theirs := boxPeer("mybox", "theirs")
	theirs.Online = false
	env.tailnet.add(theirs)

	err := env.run("up", "mybox", "--wait", "0")
	if !errors.Is(err, errNamesake) || !strings.Contains(err.Error(), "--new") ||
		!strings.Contains(err.Error(), "codebox-mybox.tail.ts.net") {
		t.Fatalf("up = %v, want it refused, naming the machine, and --new", err)
	}

	if len(env.provider.upRequests) != 0 {
		t.Fatal("a box was created")
	}

	// The other machine is online by the time the new box is: the wait
	// takes the new box's.
	env.tailnet.set(boxPeer("mybox", "theirs"))
	srv := env.joinsOnCreate(t, "mine")

	if err := env.run("up", "mybox", "--wait", "5s", "--new"); err != nil {
		t.Fatalf("up --new: %v", err)
	}

	if !asReady(srv.Commands()) || !strings.Contains(env.out.String(), "Host:     127.0.0.1") {
		t.Errorf("up --new waited on %v, and printed %q; want the new box's machine", srv.Commands(), env.out)
	}
}

// TestUp_RefusesAMachineItCannotTellApart: a machine with the box's hostname
// that reports no node ID could not be told from the box's new one, so no
// create is made, even with --new.
func TestUp_RefusesAMachineItCannotTellApart(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	env.tailnet.add(boxPeer("mybox", ""))

	for _, args := range [][]string{{"up", "mybox", "--wait", "0"}, {"up", "mybox", "--wait", "0", "--new"}} {
		if err := env.run(args...); err == nil || !strings.Contains(err.Error(), "no node ID") {
			t.Errorf("%v = %v, want it refused, for the machine's missing ID", args, err)
		}
	}

	if len(env.provider.upRequests) != 0 {
		t.Error("a box was created")
	}
}

// TestUp_RefusesToCreateWithoutTheTailnet: a create whose box's machine could
// not be told from any other is not made, even with --new.
func TestUp_RefusesToCreateWithoutTheTailnet(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	env.tailnet.fail(tailnet.ErrCLINotFound)

	for _, args := range [][]string{{"up", "mybox", "--wait", "0"}, {"up", "mybox", "--wait", "0", "--new"}} {
		if err := env.run(args...); !errors.Is(err, tailnet.ErrCLINotFound) || !strings.Contains(err.Error(), "nothing was created") {
			t.Errorf("%v = %v, want it refused, for the tailnet", args, err)
		}
	}

	if len(env.provider.upRequests) != 0 {
		t.Error("a box was created")
	}
}

// TestUp_RecordsTheBoxsMachine: once the box is ready, its machine is
// recorded in codebox's ssh_config, under its node alias, and its host keys,
// as the tailnet lists them, in known_hosts; a rebuild's machine replaces
// its predecessor's, which the wait does not take for the new one.
func TestUp_RecordsTheBoxsMachine(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	env.joinsOnCreate(t, "first")

	if err := env.run("up", "mybox", "--wait", "5s"); err != nil {
		t.Fatalf("up: %v", err)
	}

	config, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
	if err != nil || !strings.Contains(string(config), "Host codebox-mybox "+sshconfig.NodeAlias("mybox", "first")) {
		t.Errorf("ssh_config = %q (%v), want the box's entry, for its machine", config, err)
	}

	// The rebuild's machine joins while its predecessor is still online.
	env.joinsOnCreate(t, "second")

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "5s"); err != nil {
		t.Fatalf("up --recreate: %v", err)
	}

	hosts, err := os.ReadFile(sshconfig.KnownHostsPath(env.dataDir))
	if err != nil || strings.Count(string(hosts), "\n") != 1 ||
		!strings.HasPrefix(string(hosts), sshconfig.NodeAlias("mybox", "second")+" ") {
		t.Errorf("known_hosts = %q (%v), want the second machine's key alone", hosts, err)
	}
}

// TestUp_AHugeProfileIsRefused: a cloud-init document too large for the
// cloud is refused before anything is created.
func TestUp_AHugeProfileIsRefused(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	hugeProfile(t, env)

	env.provider.addBox("mybox", provider.StatusIncomplete)
	env.provider.boxes["mybox"].Profile = "huge"
	env.provider.onCreate = func(req provider.Request) error {
		_, err := cloudinit.ForVM(req, true)
		return err
	}

	if err := env.run("up", "mybox", "--wait", "0"); err == nil || !strings.Contains(err.Error(), "cloud-init") {
		t.Fatalf("up error = %v, want the cloud-init document refused as too large", err)
	}

	if env.provider.box("mybox").VMID != "" {
		t.Error("the provider created the VM")
	}
}

// A provider that builds its own image gets every package, regardless of
// how large a cloud-init document they would make.
func TestUp_AHugeProfileForAProviderThatProvisionsBoxes(t *testing.T) {
	env := newTestEnv(t)

	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	hugeProfile(t, env)

	if err := env.run("up", "mybox", "--profile", "huge", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if got := len(env.provider.upRequests[0].Create.Packages); got != cloudinit.MaxUserDataBytes/16 {
		t.Errorf("the provider was given %d packages", got)
	}
}
