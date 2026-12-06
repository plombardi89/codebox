package cli

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

const testAuthKey = "tskey-auth-ktest123-abcdef"

// writeExistingBox seeds a created box with a key pair.
func writeExistingBox(t *testing.T, env *testEnv, box *state.Box) {
	t.Helper()

	env.writeBox(t, box)

	if err := sshkey.Generate(datadir.SSHDir(env.dataDir, box.Name), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("generating keys: %v", err)
	}
}

func tailnetBox(status string) *state.Box {
	return &state.Box{
		Name: "mybox", Provider: "hetzner", Status: status, Network: state.NetworkTailscale,
		IP: "192.0.2.1", SSHPort: 2222, ProviderData: map[string]string{"server_id": "1"},
	}
}

func loadState(t *testing.T, env *testEnv, name string) *state.Box {
	t.Helper()

	st, err := state.Load(state.Path(filepath.Join(env.dataDir, name)))
	if err != nil {
		t.Fatalf("loading state: %v", err)
	}

	return st
}

// TestUp_ResumeNeedsNoAuthKey covers starting a stopped box. Every 'up'
// demanded TAILSCALE_AUTHKEY although starting a VM never uses it -- and the
// short-lived keys the README recommended had usually expired by then.
func TestUp_ResumeNeedsNoAuthKey(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", "")
	writeExistingBox(t, env, tailnetBox(state.StatusDown))

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if env.provider.upCalls != 1 || !env.provider.upRequests[0].UserData.IsZero() {
		t.Error("resume did not call Up with a plain resume request")
	}

	if st := loadState(t, env, "mybox"); st.Status != state.StatusUp || st.Network != state.NetworkTailscale {
		t.Errorf("state = %+v, want an up tailnet box", st)
	}
}

// TestUp_ResumeKeepsAPublicBoxPublic covers a box created with
// --no-tailscale and started without the flag: it used to be given a tailnet
// name it had never joined, and every 'up' then timed out probing it.
func TestUp_ResumeKeepsAPublicBoxPublic(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	box := tailnetBox(state.StatusDown)
	box.Network = state.NetworkPublic
	writeExistingBox(t, env, box)

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	st := loadState(t, env, "mybox")
	if st.Network != state.NetworkPublic || st.TailscaleHost != "" {
		t.Errorf("network = %q, tailscale host = %q; a public box must stay public", st.Network, st.TailscaleHost)
	}
}

func TestUp_ResumeRejectsCreateOnlyFlags(t *testing.T) {
	for _, flags := range [][]string{
		{"--no-tailscale"},
		{"--ssh-allow-cidr", "203.0.113.0/24"},
		{"--profile", "python"},
	} {
		env := newTestEnv(t)
		writeExistingBox(t, env, tailnetBox(state.StatusDown))

		err := env.run(append([]string{"up", "mybox", "--wait", "0"}, flags...)...)
		if err == nil || !strings.Contains(err.Error(), "--recreate") {
			t.Errorf("up %v: error = %v, want it refused with a pointer to --recreate", flags, err)
		}

		if env.provider.upCalls != 0 {
			t.Errorf("up %v called the provider", flags)
		}
	}
}

// TestUp_FailedResumeKeepsTheStatus covers a resume that fails, for example
// for a missing API token: marking the box "provisioning" made 'ssh' refuse a
// box that was in fact running.
func TestUp_FailedResumeKeepsTheStatus(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	env.provider.err = errFakeProvider

	if err := env.run("up", "mybox", "--wait", "0"); err == nil {
		t.Fatal("up succeeded despite the provider failing")
	}

	if st := loadState(t, env, "mybox"); st.Status != state.StatusUp {
		t.Errorf("status = %q after a failed resume, want it unchanged", st.Status)
	}
}

// TestUp_ResumeRecreatesAMissingVM covers a VM deleted out of band: the
// provider asks for a create request, which needs the auth key only then.
func TestUp_ResumeRecreatesAMissingVM(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	env.provider.vmMissing = true

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if env.provider.upCalls != 2 {
		t.Fatalf("Up called %d times, want a resume then a create", env.provider.upCalls)
	}

	if env.provider.upRequests[1].UserData.IsZero() {
		t.Error("the second Up carried no cloud-init document")
	}
}

func TestUp_MissingVMWithoutAnAuthKeyExplains(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", "")
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	env.provider.vmMissing = true

	err := env.run("up", "mybox", "--wait", "0")
	if err == nil || !strings.Contains(err.Error(), "no longer exists") || !strings.Contains(err.Error(), "TAILSCALE_AUTHKEY") {
		t.Errorf("error = %v, want it to explain the VM is gone and the key is needed", err)
	}
}

// TestUp_RecreateRequiresConfirmation guards the disk: --recreate destroys
// the VM and everything on it, and used to do so without asking.
func TestUp_RecreateRequiresConfirmation(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	err := env.run("up", "mybox", "--recreate", "--wait", "0")
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("error = %v, want a refusal asking for --yes", err)
	}

	if env.provider.destroyVMCalls != 0 {
		t.Error("the VM was destroyed without confirmation")
	}
}

func TestUp_RecreateWithYes(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	box := tailnetBox(state.StatusUp)
	box.TailscaleHost = "codebox-mybox.tail.ts.net"
	writeExistingBox(t, env, box)

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0"); err != nil {
		t.Fatalf("up --recreate --yes: %v", err)
	}

	if env.provider.destroyVMCalls != 1 || env.provider.upCalls != 1 {
		t.Errorf("destroy=%d up=%d, want one of each", env.provider.destroyVMCalls, env.provider.upCalls)
	}

	if env.provider.upRequests[0].UserData.IsZero() {
		t.Error("the recreated VM got no cloud-init document")
	}

	// The new VM is a new tailnet machine; its name is resolved afresh.
	if st := loadState(t, env, "mybox"); st.TailscaleHost != "" {
		t.Errorf("TailscaleHost = %q, want the previous machine's name cleared", st.TailscaleHost)
	}
}

// TestUp_RecreateValidatesBeforeDestroying is the data-loss case: the VM and
// its disk were destroyed first, and only then did a missing auth key or a
// mistyped profile make the command fail.
func TestUp_RecreateValidatesBeforeDestroying(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T) []string{
		"missing auth key": func(t *testing.T) []string {
			t.Setenv("TAILSCALE_AUTHKEY", "")

			return nil
		},
		"missing profile": func(t *testing.T) []string {
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			return []string{"--profile", "nosuchprofile"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			writeExistingBox(t, env, tailnetBox(state.StatusUp))

			extra := setup(t)

			err := env.run(append([]string{"up", "mybox", "--recreate", "--yes", "--wait", "0"}, extra...)...)
			if err == nil {
				t.Fatal("up --recreate succeeded with invalid inputs")
			}

			if env.provider.destroyVMCalls != 0 {
				t.Error("the VM was destroyed before the inputs were validated")
			}
		})
	}
}

// TestUp_NewBoxFailureLeavesNoDirectory ensures a rejected create leaves no
// half-made box behind for 'ls' to list and 'up' to trip over.
func TestUp_NewBoxFailureLeavesNoDirectory(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", "")

	if err := env.run("up", "newbox", "--wait", "0"); err == nil {
		t.Fatal("up created a tailnet box without an auth key")
	}

	if _, err := os.Stat(filepath.Join(env.dataDir, "newbox")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("box directory exists after a rejected create (stat error %v)", err)
	}

	if env.provider.upCalls != 0 {
		t.Error("the provider was called")
	}
}

func TestUp_NewBoxRecordsItsNetworkMode(t *testing.T) {
	env := newTestEnv(t)

	if err := env.run("up", "newbox", "--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	st := loadState(t, env, "newbox")
	if st.Network != state.NetworkPublic {
		t.Errorf("Network = %q, want public", st.Network)
	}

	req := env.provider.upRequests[0]
	if len(req.AllowedSSHCIDRs) != 1 || req.AllowedSSHCIDRs[0] != "203.0.113.0/24" {
		t.Errorf("AllowedSSHCIDRs = %v, want the given range", req.AllowedSSHCIDRs)
	}
}

func TestUp_NewTailnetBox(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	if err := env.run("up", "newbox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	st := loadState(t, env, "newbox")
	if st.Network != state.NetworkTailscale {
		t.Errorf("Network = %q, want tailscale", st.Network)
	}

	if len(env.provider.upRequests[0].AllowedSSHCIDRs) != 0 {
		t.Error("a tailnet box was created with public SSH allowances")
	}
}

// TestUp_PassesTheAuthKeyThrough covers a key of unusual form: codebox treats
// it as opaque and hands it to the box unchanged.
func TestUp_PassesTheAuthKeyThrough(t *testing.T) {
	env := newTestEnv(t)

	const key = `opaque "value" with: odd # characters`

	t.Setenv("TAILSCALE_AUTHKEY", key)

	if err := env.run("up", "newbox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	var doc struct {
		WriteFiles []struct {
			Content string `yaml:"content"`
		} `yaml:"write_files"`
	}

	if err := yaml.Unmarshal([]byte(env.provider.upRequests[0].UserData.Reveal()), &doc); err != nil {
		t.Fatalf("parsing the cloud-init document: %v", err)
	}

	for _, f := range doc.WriteFiles {
		if f.Content == key {
			return
		}
	}

	t.Errorf("the cloud-init document does not carry the key unchanged: %+v", doc.WriteFiles)
}

// TestUp_CreatesADeletedBoxAgain covers 'up' after 'rm --keep-local': the box
// is created afresh, keeping its key pair.
func TestUp_CreatesADeletedBoxAgain(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	box := tailnetBox(state.StatusDeleted)
	box.ProviderData = nil
	writeExistingBox(t, env, box)

	keyBefore, err := os.ReadFile(sshkey.PrivateKeyPath(datadir.SSHDir(env.dataDir, "mybox")))
	if err != nil {
		t.Fatalf("reading key: %v", err)
	}

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if env.provider.upCalls != 1 || env.provider.upRequests[0].UserData.IsZero() {
		t.Error("up did not create the deleted box")
	}

	keyAfter, err := os.ReadFile(sshkey.PrivateKeyPath(datadir.SSHDir(env.dataDir, "mybox")))
	if err != nil {
		t.Fatalf("reading key: %v", err)
	}

	if string(keyBefore) != string(keyAfter) {
		t.Error("the box's key pair was replaced")
	}
}

// TestUp_FailedRecreateOfAMissingVMDoesNotPanic covers a create request that
// cannot be built after the provider reports the VM gone: the deferred save
// was handed the empty request's nil box and panicked.
func TestUp_FailedRecreateOfAMissingVMDoesNotPanic(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	env.provider.vmMissing = true

	// Without the public key, the create request cannot be built.
	if err := os.Remove(sshkey.PublicKeyPath(datadir.SSHDir(env.dataDir, "mybox"))); err != nil {
		t.Fatalf("removing public key: %v", err)
	}

	if err := env.run("up", "mybox", "--wait", "0"); err == nil {
		t.Fatal("up succeeded without a public key to create the VM with")
	}

	if st := loadState(t, env, "mybox"); st.Name != "mybox" {
		t.Errorf("state was not preserved: %+v", st)
	}
}

// TestUp_RetryingAFailedCreateWithTheSameFlags covers the obvious retry after
// a first create failed partway: re-running the same 'up --no-tailscale
// --ssh-allow-cidr ...' was refused, with a pointer to a destructive
// --recreate.
func TestUp_RetryingAFailedCreateWithTheSameFlags(t *testing.T) {
	env := newTestEnv(t)
	args := []string{"up", "mybox", "--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24", "--wait", "0"}

	env.provider.err = errFakeProvider

	if err := env.run(args...); err == nil {
		t.Fatal("up succeeded despite the provider failing")
	}

	if got := loadState(t, env, "mybox").SSHAllowCIDR; got != "203.0.113.0/24" {
		t.Errorf("recorded ssh_allow_cidr = %q, want the range chosen", got)
	}

	// The first attempt created no VM, so the retry has to create one.
	env.provider.err = nil
	env.provider.vmMissing = true

	if err := env.run(args...); err != nil {
		t.Fatalf("re-running the same up: %v", err)
	}

	last := env.provider.upRequests[len(env.provider.upRequests)-1]
	if !slices.Equal(last.AllowedSSHCIDRs, []string{"203.0.113.0/24"}) {
		t.Errorf("created with SSH allowed from %v, want the chosen range", last.AllowedSSHCIDRs)
	}
}

func TestUp_AcceptsAMatchingProfile(t *testing.T) {
	env := newTestEnv(t)

	box := tailnetBox(state.StatusDown)
	box.Profile = "python"
	writeExistingBox(t, env, box)

	if err := env.run("up", "mybox", "--profile", "python", "--wait", "0"); err != nil {
		t.Fatalf("up with the box's own profile: %v", err)
	}
}

// TestUp_RebuildReusesTheChosenAllowCIDR covers a public box whose VM was
// deleted out of band: rebuilding it detected this machine's address afresh,
// silently narrowing a box created for a whole range to one address.
func TestUp_RebuildReusesTheChosenAllowCIDR(t *testing.T) {
	env := newTestEnv(t)

	box := tailnetBox(state.StatusUp)
	box.Network = state.NetworkPublic
	box.SSHAllowCIDR = "198.51.100.0/24"
	writeExistingBox(t, env, box)

	env.provider.vmMissing = true

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	last := env.provider.upRequests[len(env.provider.upRequests)-1]
	if !slices.Equal(last.AllowedSSHCIDRs, []string{"198.51.100.0/24"}) {
		t.Errorf("rebuilt with SSH allowed from %v, want the recorded range", last.AllowedSSHCIDRs)
	}

	if got := loadState(t, env, "mybox").SSHAllowCIDR; got != "198.51.100.0/24" {
		t.Errorf("ssh_allow_cidr = %q after the rebuild, want it kept", got)
	}
}

func TestUp_RefusesADifferentAllowCIDR(t *testing.T) {
	env := newTestEnv(t)

	box := tailnetBox(state.StatusDown)
	box.Network = state.NetworkPublic
	box.SSHAllowCIDR = "198.51.100.0/24"
	writeExistingBox(t, env, box)

	err := env.run("up", "mybox", "--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24", "--wait", "0")
	if err == nil || !strings.Contains(err.Error(), "--recreate") {
		t.Errorf("error = %v, want a different range refused with a pointer to --recreate", err)
	}
}
