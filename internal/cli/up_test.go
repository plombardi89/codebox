package cli

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

const testAuthKey = "tskey-auth-ktest123-abcdef"

// writeExistingBox seeds a created box with a key pair.
func writeExistingBox(t *testing.T, env *testEnv, box *state.Box) {
	t.Helper()

	env.writeBox(t, box)
}

func tailnetBox(status string) *state.Box {
	return &state.Box{
		Name: "mybox", Provider: "hetzner", Status: status, Network: state.NetworkTailscale,
		IP: "192.0.2.1", SSHPort: 2222, ProviderData: map[string]string{"server_id": "1"}, VMID: "vm-1",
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

// TestUp_Resume starts a stopped box as it was created. Starting a VM needs
// no Tailscale auth key, and a box created without Tailscale stays public
// even when a key is set.
func TestUp_Resume(t *testing.T) {
	for network, authKey := range map[string]string{
		state.NetworkTailscale: "",
		state.NetworkPublic:    testAuthKey,
	} {
		t.Run(network, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv("TAILSCALE_AUTHKEY", authKey)

			box := tailnetBox(state.StatusDown)
			box.Network = network
			writeExistingBox(t, env, box)

			if err := env.run("up", "mybox", "--wait", "0"); err != nil {
				t.Fatalf("up: %v", err)
			}

			if env.provider.upCalls != 1 || !env.provider.upRequests[0].UserData.IsZero() {
				t.Error("resume did not call Up with a plain resume request")
			}

			if st := loadState(t, env, "mybox"); st.Status != state.StatusUp || st.Network != network || st.TailscaleHost != "" {
				t.Errorf("state = %+v, want an up %s box", st, network)
			}
		})
	}
}

// TestUp_ResumeChecksCreateOnlyFlags: a flag that applies only when a box is
// created is accepted on resume if it asks for what the box already has --
// so a create that failed partway can be retried as it was typed -- and
// refused with a pointer to --recreate otherwise.
func TestUp_ResumeChecksCreateOnlyFlags(t *testing.T) {
	for name, tt := range map[string]struct {
		network, profile, cidr string
		flags                  []string
		wantRefused            bool
	}{
		"--no-tailscale for a tailnet box": {
			network: state.NetworkTailscale, flags: []string{"--no-tailscale"}, wantRefused: true,
		},
		"--ssh-allow-cidr for a tailnet box": {
			network: state.NetworkTailscale, flags: []string{"--ssh-allow-cidr", "203.0.113.0/24"}, wantRefused: true,
		},
		"a different --profile": {
			network: state.NetworkTailscale, flags: []string{"--profile", "python"}, wantRefused: true,
		},
		"the box's own --profile": {
			network: state.NetworkTailscale, profile: "python", flags: []string{"--profile", "python"},
		},
		"a different --ssh-allow-cidr": {
			network: state.NetworkPublic, cidr: "198.51.100.0/24",
			flags: []string{"--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24"}, wantRefused: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)

			box := tailnetBox(state.StatusDown)
			box.Network, box.Profile, box.SSHAllowCIDR = tt.network, tt.profile, tt.cidr
			writeExistingBox(t, env, box)

			err := env.run(append([]string{"up", "mybox", "--wait", "0"}, tt.flags...)...)

			switch {
			case !tt.wantRefused && err != nil:
				t.Errorf("up %v: %v", tt.flags, err)
			case tt.wantRefused && (err == nil || !strings.Contains(err.Error(), "--recreate")):
				t.Errorf("up %v: error = %v, want it refused with a pointer to --recreate", tt.flags, err)
			case tt.wantRefused && env.provider.upCalls != 0:
				t.Errorf("up %v called the provider", tt.flags)
			}
		})
	}
}

// TestUp_FailedResumeKeepsTheStatus covers a resume that fails, for example
// for a missing API token: marking the box "provisioning" would make 'ssh'
// refuse a box that is in fact running.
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

// TestUp_ResumesAVersion1Box: a box saved as state schema version 1 is
// resumed as it was recorded -- reached with its key, on port 2222, or with
// Tailscale SSH, on port 22 -- even by a provider whose new VMs run
// Tailscale SSH, and saved as version 2.
func TestUp_ResumesAVersion1Box(t *testing.T) {
	tailscaleSSH := tailscaleSSHBox(state.TailscaleSSHPort)
	tailscaleSSH.Status = state.StatusDown

	for name, box := range map[string]*state.Box{
		"reached with its key":       tailnetBox(state.StatusDown),
		"reached with Tailscale SSH": tailscaleSSH,
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.tailscaleSSH = true

			writeExistingBox(t, env, box)

			path := state.Path(filepath.Join(env.dataDir, "mybox"))

			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			v1 := strings.Replace(string(data), fmt.Sprintf(`"schema_version": %d`, state.SchemaVersion),
				`"schema_version": 1`, 1)
			if v1 == string(data) {
				t.Fatalf("state %s has no schema version %d to rewrite", data, state.SchemaVersion)
			}

			if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
				t.Fatal(err)
			}

			if err := env.run("up", "mybox", "--wait", "0"); err != nil {
				t.Fatalf("up: %v", err)
			}

			st := loadState(t, env, "mybox")
			if st.SchemaVersion != state.SchemaVersion || st.TailscaleSSH != box.TailscaleSSH || st.SSHPort != box.SSHPort {
				t.Errorf("saved as version %d, Tailscale SSH %v, port %d; want version %d, %v, %d",
					st.SchemaVersion, st.TailscaleSSH, st.SSHPort, state.SchemaVersion, box.TailscaleSSH, box.SSHPort)
			}
		})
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

// TestUp_AMissingVMIsCreatedOnlyWithTheBoxsPrivateKey: a VM created for a
// box whose VM is gone trusts the box's public key alone. Without the
// private key that pairs with it, or with another, nothing could log in to
// it with the box's key, so no VM is created; with the private key alone, the
// public key it derives is the one the VM trusts. A VM reached with
// Tailscale SSH is logged in to with no key, and is created without it.
func TestUp_AMissingVMIsCreatedOnlyWithTheBoxsPrivateKey(t *testing.T) {
	removePrivateKey := func(t *testing.T, sshDir string) {
		t.Helper()

		if err := os.Remove(sshkey.PrivateKeyPath(sshDir)); err != nil {
			t.Fatal(err)
		}
	}

	for name, tt := range map[string]struct {
		change       func(t *testing.T, sshDir string)
		tailscaleSSH bool
		wantCreated  bool
	}{
		"no private key, reached with Tailscale SSH": {
			change: removePrivateKey, tailscaleSSH: true, wantCreated: true,
		},
		"no private key": {change: removePrivateKey},
		"another private key": {change: func(t *testing.T, sshDir string) {
			t.Helper()

			other := t.TempDir()
			if err := sshkey.Generate(other, discardLog()); err != nil {
				t.Fatal(err)
			}

			key, err := os.ReadFile(sshkey.PrivateKeyPath(other))
			if err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(sshkey.PrivateKeyPath(sshDir), key, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"no public key": {
			change: func(t *testing.T, sshDir string) {
				t.Helper()

				if err := os.Remove(sshkey.PublicKeyPath(sshDir)); err != nil {
					t.Fatal(err)
				}
			},
			wantCreated: true,
		},
		"a public key with a tab before its comment": {
			change: func(t *testing.T, sshDir string) {
				t.Helper()

				pub, err := sshkey.ReadPublicKey(sshDir)
				if err != nil {
					t.Fatal(err)
				}

				fields := strings.Fields(pub)
				tabbed := fields[0] + " " + fields[1] + "\tme@laptop\n"

				if err := os.WriteFile(sshkey.PublicKeyPath(sshDir), []byte(tabbed), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantCreated: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
			writeExistingBox(t, env, tailnetBox(state.StatusUp))
			env.provider.vmMissing = true
			env.provider.tailscaleSSH = tt.tailscaleSSH

			tt.change(t, datadir.SSHDir(env.dataDir, "mybox"))

			// What the VM is to trust, as read once the files have changed.
			pub, _, _ := boxKey(env.dataDir, "mybox")

			err := env.run("up", "mybox", "--wait", "0")

			switch {
			case tt.wantCreated && (err != nil || env.provider.upCalls != 2 ||
				env.provider.upRequests[1].SSHPublicKey != pub):
				t.Errorf("up = %v after %d calls; want a VM created trusting the box's key", err, env.provider.upCalls)
			case !tt.wantCreated && (err == nil || env.provider.upCalls != 1):
				t.Errorf("up = %v after %d calls; want it refused before a VM is created", err, env.provider.upCalls)
			}
		})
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
// the VM and everything on it.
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

// TestUp_RecreateWithYes builds a new VM with fresh cloud-init.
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

// TestUp_RecreateClearsTTLGrants: a new VM's firewall admits only what it was
// created with, so a --ttl command still waiting has nothing left to revoke --
// and a range granted afresh later is not its to revoke either.
func TestUp_RecreateClearsTTLGrants(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	box := tailnetBox(state.StatusUp)
	box.AddTTLGrant("203.0.113.7/32", time.Now().Add(time.Hour))
	writeExistingBox(t, env, box)

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0"); err != nil {
		t.Fatalf("up --recreate: %v", err)
	}

	if grants := loadState(t, env, "mybox").TTLGrants; len(grants) != 0 {
		t.Errorf("TTL grants = %+v after the recreate, want none", grants)
	}
}

// TestUp_FailedCreateClearsTTLGrants: a create rewrites codebox's SSH rule to
// what the new VM is created with, so it takes over every range a --ttl
// command holds, whether or not the create then succeeds. Were a grant's
// record left, its command would later revoke a range the failed rebuild
// had made permanent -- the only way into a --no-tailscale box, say.
func TestUp_FailedCreateClearsTTLGrants(t *testing.T) {
	for name, tt := range map[string]struct {
		args      []string
		vmMissing bool
	}{
		"up --recreate":                {args: []string{"--recreate", "--yes"}},
		"up of a box whose VM is gone": {vmMissing: true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			box := tailnetBox(state.StatusUp)
			box.AddTTLGrant("203.0.113.7/32", time.Now().Add(time.Hour))
			writeExistingBox(t, env, box)

			env.provider.vmMissing = tt.vmMissing
			env.provider.createErr = errFakeProvider

			if err := env.run(append([]string{"up", "mybox", "--wait", "0"}, tt.args...)...); !errors.Is(err, errFakeProvider) {
				t.Fatalf("up: error = %v, want the failed create", err)
			}

			if last := env.provider.upRequests[len(env.provider.upRequests)-1]; last.UserData.IsZero() {
				t.Fatal("the provider was not asked to create the VM")
			}

			if grants := loadState(t, env, "mybox").TTLGrants; len(grants) != 0 {
				t.Errorf("TTL grants = %+v after a failed create, want none", grants)
			}
		})
	}
}

// TestUp_SavesWhatTheProviderRecordsAsItCreates covers a create killed
// outright (SIGKILL) once the provider has recorded where it creates the
// box -- say an Azure subscription chosen with --azure-subscription-id, not
// the environment's -- and what it has made. No deferred save runs then, so
// the provider saves the box through the request's Checkpoint as it goes,
// and what it saved must be on disk at once: otherwise a later 'rm' looks
// in the environment's subscription, finds nothing, and forgets a box whose
// VM is billed in the other.
func TestUp_SavesWhatTheProviderRecordsAsItCreates(t *testing.T) {
	recorded := map[string]string{"subscription_id": "subscription-a", "resource_group": "codebox-mybox"}

	for name, tt := range map[string]struct {
		existing  bool
		vmMissing bool
		args      []string
	}{
		"a new box":                    {},
		"up --recreate":                {existing: true, args: []string{"--recreate", "--yes"}},
		"up of a box whose VM is gone": {existing: true, vmMissing: true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			if tt.existing {
				writeExistingBox(t, env, tailnetBox(state.StatusUp))
			}

			env.provider.vmMissing = tt.vmMissing

			errKilled := errors.New("killed")

			var onDisk *state.Box

			env.provider.onCreate = func(req provider.Request) error {
				req.Box.EnsureProviderData()
				maps.Copy(req.Box.ProviderData, recorded)

				if err := req.SaveCheckpoint(); err != nil {
					return err
				}

				onDisk = loadState(t, env, "mybox")

				return errKilled
			}

			err := env.run(append([]string{"up", "mybox", "--wait", "0"}, tt.args...)...)
			if !errors.Is(err, errKilled) {
				t.Fatalf("up: error = %v, want the provider's", err)
			}

			if onDisk == nil {
				t.Fatal("the provider was not asked to create the VM")
			}

			for k, v := range recorded {
				if onDisk.ProviderData[k] != v {
					t.Errorf("on disk when the provider saved the box: %s = %q, want %q", k, onDisk.ProviderData[k], v)
				}
			}

			if onDisk.Status != state.StatusProvisioning {
				t.Errorf("on disk when the provider saved the box: status %q, want provisioning", onDisk.Status)
			}
		})
	}
}

// TestUp_RecreateWithThePrivateKeyAlone: a box reached with its key, whose
// public key file is gone, is rebuilt with the public key its private key
// derives, as it is created.
func TestUp_RecreateWithThePrivateKeyAlone(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	want, _, err := boxKey(env.dataDir, "mybox")
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(sshkey.PublicKeyPath(datadir.SSHDir(env.dataDir, "mybox"))); err != nil {
		t.Fatal(err)
	}

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0"); err != nil {
		t.Fatalf("up --recreate: %v", err)
	}

	if reqs := env.provider.upRequests; len(reqs) != 1 || reqs[0].SSHPublicKey != strings.TrimSpace(want) {
		t.Errorf("created %d VMs; want one trusting the box's key", len(reqs))
	}
}

// TestUp_RecreateOfATailscaleSSHBoxNeedsNoPrivateKey: a box whose new VM
// is reached with Tailscale SSH is logged in to with no key, so it is
// rebuilt without a private key that pairs with its public key, which is all
// marks its resources as its own.
func TestUp_RecreateOfATailscaleSSHBoxNeedsNoPrivateKey(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, sshDir string){
		"missing private key": func(t *testing.T, sshDir string) {
			t.Helper()

			if err := os.Remove(sshkey.PrivateKeyPath(sshDir)); err != nil {
				t.Fatal(err)
			}
		},
		"unreadable private key": func(t *testing.T, sshDir string) {
			t.Helper()

			if err := os.WriteFile(sshkey.PrivateKeyPath(sshDir), []byte("not a key"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.tailscaleSSH = true

			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
			writeExistingBox(t, env, tailscaleSSHBox(state.TailscaleSSHPort))

			change(t, datadir.SSHDir(env.dataDir, "mybox"))

			if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0"); err != nil {
				t.Fatalf("up --recreate: %v", err)
			}

			if len(env.provider.destroyRequests) != 1 || len(env.provider.upRequests) != 1 ||
				env.provider.upRequests[0].UserData.IsZero() {
				t.Errorf("destroyed %d, created %d; want the box rebuilt",
					len(env.provider.destroyRequests), len(env.provider.upRequests))
			}
		})
	}
}

// TestUp_RecreateValidatesBeforeDestroying guards the disk: anything that
// would fail the rebuild fails before the VM is destroyed.
func TestUp_RecreateValidatesBeforeDestroying(t *testing.T) {
	writePublicKey := func(t *testing.T, env *testEnv, key string) {
		t.Helper()

		path := sshkey.PublicKeyPath(datadir.SSHDir(env.dataDir, "mybox"))
		if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
			t.Fatalf("writing public key: %v", err)
		}
	}

	for name, tt := range map[string]struct {
		setup   func(t *testing.T, env *testEnv) []string
		wantErr string
	}{
		"missing auth key": {setup: func(t *testing.T, _ *testEnv) []string {
			t.Setenv("TAILSCALE_AUTHKEY", "")

			return nil
		}},
		"missing profile": {setup: func(*testing.T, *testEnv) []string {
			return []string{"--profile", "nosuchprofile"}
		}},
		"invalid --wait": {wantErr: "--wait", setup: func(*testing.T, *testEnv) []string {
			return []string{"--wait", "soon"}
		}},
		"the provider would refuse the rebuild": {wantErr: "region", setup: func(_ *testing.T, env *testEnv) []string {
			env.provider.rebuildErr = errors.New("the box cannot move to another region")

			return nil
		}},
		"the box's resources are not its own": {wantErr: "rm mybox --forget", setup: func(_ *testing.T, env *testEnv) []string {
			env.provider.rebuildErr = fmt.Errorf("the group is another box's: %w", provider.ErrNotOwned)

			return nil
		}},
		"missing private key": {wantErr: "private key", setup: func(t *testing.T, env *testEnv) []string {
			if err := os.Remove(sshkey.PrivateKeyPath(datadir.SSHDir(env.dataDir, "mybox"))); err != nil {
				t.Fatalf("removing private key: %v", err)
			}

			return nil
		}},
		"unreadable private key": {wantErr: "private key", setup: func(t *testing.T, env *testEnv) []string {
			if err := os.WriteFile(sshkey.PrivateKeyPath(datadir.SSHDir(env.dataDir, "mybox")),
				[]byte("not a key"), 0o600); err != nil {
				t.Fatalf("writing private key: %v", err)
			}

			return nil
		}},
		"public key of another pair": {wantErr: "does not match", setup: func(t *testing.T, env *testEnv) []string {
			other := t.TempDir()
			if err := sshkey.Generate(other, discardLog()); err != nil {
				t.Fatalf("generating keys: %v", err)
			}

			pub, err := sshkey.ReadPublicKey(other)
			if err != nil {
				t.Fatalf("reading public key: %v", err)
			}

			writePublicKey(t, env, pub)

			return nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
			writeExistingBox(t, env, tailnetBox(state.StatusUp))

			extra := tt.setup(t, env)

			err := env.run(append([]string{"up", "mybox", "--recreate", "--yes", "--wait", "0"}, extra...)...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("up --recreate error = %v, want one mentioning %q", err, tt.wantErr)
			}

			if env.provider.destroyVMCalls != 0 || env.provider.upCalls != 0 {
				t.Error("the VM was destroyed before the inputs were validated")
			}
		})
	}
}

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

// TestUp_FailedRecreateKeepsTheSurvivingVMsSettings: when DestroyVM fails,
// the old VM is still there and still reached as it was. Only what the
// provider reports deleting is recorded; the settings the replacement was to
// have are not.
func TestUp_FailedRecreateKeepsTheSurvivingVMsSettings(t *testing.T) {
	publicBox := tailnetBox(state.StatusUp)
	publicBox.Network, publicBox.SSHAllowCIDR = state.NetworkPublic, "198.51.100.0/24"

	tailnet := tailnetBox(state.StatusUp)
	tailnet.TailscaleHost, tailnet.Profile = "codebox-mybox-1.tail.ts.net", "python"

	tailscaleSSH := tailnetBox(state.StatusUp)
	tailscaleSSH.TailscaleSSH, tailscaleSSH.SSHPort = true, state.TailscaleSSHPort

	for name, tt := range map[string]struct {
		box   *state.Box
		flags []string
		// tailscaleSSH is set for a provider that reaches its tailnet
		// boxes with Tailscale SSH.
		tailscaleSSH bool
	}{
		"public box rebuilt for the tailnet": {box: publicBox, flags: []string{"--no-tailscale=false"}},
		"tailnet box rebuilt public": {
			box: tailnet, flags: []string{"--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24", "--profile", "go"},
		},
		"Tailscale SSH box rebuilt public": {
			box: tailscaleSSH, flags: []string{"--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24"},
			tailscaleSSH: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.tailscaleSSH = tt.tailscaleSSH

			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			tt.box.ProviderData = map[string]string{"server_id": "1", "volume_id": "2"}
			writeExistingBox(t, env, tt.box)
			writeProfiles(t, env, "python", "go")

			env.provider.destroyErr = errFakeProvider
			env.provider.destroyClears = []string{"volume_id"}

			args := append([]string{"up", "mybox", "--recreate", "--yes", "--wait", "0"}, tt.flags...)
			if err := env.run(args...); !errors.Is(err, errFakeProvider) {
				t.Fatalf("up --recreate error = %v, want the DestroyVM failure", err)
			}

			st := loadState(t, env, "mybox")

			if st.Network != tt.box.Network || st.SSHAllowCIDR != tt.box.SSHAllowCIDR ||
				st.TailscaleHost != tt.box.TailscaleHost || st.Profile != tt.box.Profile {
				t.Errorf("state = network %q, cidr %q, host %q, profile %q; want the surviving VM's: %q, %q, %q, %q",
					st.Network, st.SSHAllowCIDR, st.TailscaleHost, st.Profile,
					tt.box.Network, tt.box.SSHAllowCIDR, tt.box.TailscaleHost, tt.box.Profile)
			}

			if st.TailscaleSSH != tt.box.TailscaleSSH || st.SSHPort != tt.box.SSHPort {
				t.Errorf("state = Tailscale SSH %v on port %d; want the surviving VM's: %v on %d",
					st.TailscaleSSH, st.SSHPort, tt.box.TailscaleSSH, tt.box.SSHPort)
			}

			if _, ok := st.ProviderData["volume_id"]; ok || st.ProviderData["server_id"] != "1" {
				t.Errorf("ProviderData = %v, want only what DestroyVM deleted cleared", st.ProviderData)
			}
		})
	}
}

// TestUp_RecreateAsksTheProviderAboutTheNewVM: the provider sees the very
// request the new VM will be created with.
func TestUp_RecreateAsksTheProviderAboutTheNewVM(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0"); err != nil {
		t.Fatalf("up --recreate: %v", err)
	}

	if len(env.provider.rebuildRequests) != 1 || env.provider.rebuildRequests[0].UserData.IsZero() {
		t.Fatalf("CheckRebuild requests = %+v, want the create request", env.provider.rebuildRequests)
	}

	if got, want := env.provider.rebuildRequests[0].UserData, env.provider.upRequests[0].UserData; got != want {
		t.Error("CheckRebuild was given a different request from the one the VM was created with")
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

// TestUp_NewBox records a new box's network mode, and opens public SSH only
// for a box created without Tailscale, and only to the range given.
func TestUp_NewBox(t *testing.T) {
	for network, tt := range map[string]struct {
		authKey string
		flags   []string
		allowed []string
	}{
		state.NetworkTailscale: {authKey: testAuthKey},
		state.NetworkPublic: {
			flags: []string{"--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24"}, allowed: []string{"203.0.113.0/24"},
		},
	} {
		t.Run(network, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv("TAILSCALE_AUTHKEY", tt.authKey)

			if err := env.run(append([]string{"up", "newbox", "--wait", "0"}, tt.flags...)...); err != nil {
				t.Fatalf("up: %v", err)
			}

			if st := loadState(t, env, "newbox"); st.Network != network {
				t.Errorf("Network = %q, want %q", st.Network, network)
			}

			if got := env.provider.upRequests[0].AllowedSSHCIDRs; !slices.Equal(got, tt.allowed) {
				t.Errorf("AllowedSSHCIDRs = %v, want %v", got, tt.allowed)
			}
		})
	}
}

// TestUp_OpeningSSHToEveryoneRequiresConfirmation applies the rule 'firewall
// allow' has: a box reachable from an entire address family is confirmed
// first, and refused on a non-terminal without --yes, before anything is
// created.
func TestUp_OpeningSSHToEveryoneRequiresConfirmation(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
		t.Run(cidr, func(t *testing.T) {
			env := newTestEnv(t)
			args := []string{"up", "newbox", "--no-tailscale", "--ssh-allow-cidr", cidr, "--wait", "0"}

			err := env.run(args...)
			if err == nil || !strings.Contains(err.Error(), "--yes") {
				t.Fatalf("error = %v, want a refusal asking for --yes", err)
			}

			if env.provider.upCalls != 0 {
				t.Error("the provider was called without confirmation")
			}

			if _, err := os.Stat(filepath.Join(env.dataDir, "newbox")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("box directory exists after a refused create (stat error %v)", err)
			}

			if err := env.run(append(args, "--yes")...); err != nil {
				t.Fatalf("with --yes: %v", err)
			}

			if got := env.provider.upRequests[0].AllowedSSHCIDRs; !slices.Equal(got, []string{cidr}) {
				t.Errorf("AllowedSSHCIDRs = %v, want %s", got, cidr)
			}
		})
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

	if !strings.Contains(env.provider.upRequests[0].UserData.Reveal(), testAuthKey) {
		t.Error("the cloud-init document does not carry the auth key")
	}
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
// cannot be built after the provider reports the VM gone: the box's state is
// still saved.
func TestUp_FailedRecreateOfAMissingVMDoesNotPanic(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	box := tailnetBox(state.StatusUp)
	box.Profile = "huge"
	writeExistingBox(t, env, box)
	env.provider.vmMissing = true

	// A profile whose packages do not fit the provider's user-data limit,
	// so the create request cannot be built.
	var profile strings.Builder

	profile.WriteString("packages:\n")

	for i := range cloudinit.MaxUserDataBytes / 16 {
		fmt.Fprintf(&profile, "  - package-%06d\n", i)
	}

	writeProfile(t, env, "huge", profile.String())

	if err := env.run("up", "mybox", "--wait", "0"); err == nil || !strings.Contains(err.Error(), "cloud-init") {
		t.Fatalf("up error = %v, want the cloud-init document refused as too large", err)
	}

	if st := loadState(t, env, "mybox"); st.Name != "mybox" {
		t.Errorf("state was not preserved: %+v", st)
	}
}

// TestUp_AHugeProfileForAProviderThatProvisionsBoxes: a provider that sets a
// box up itself sends the cloud-init document to no cloud, whose limit on
// its size does not then apply.
func TestUp_AHugeProfileForAProviderThatProvisionsBoxes(t *testing.T) {
	env := newTestEnv(t)
	env.provider.selfProvisions = true

	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	var profile strings.Builder

	profile.WriteString("packages:\n")

	for i := range cloudinit.MaxUserDataBytes / 16 {
		fmt.Fprintf(&profile, "  - package-%06d\n", i)
	}

	writeProfile(t, env, "huge", profile.String())

	if err := env.run("up", "mybox", "--profile", "huge", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if got := len(env.provider.upRequests[0].ExtraPackages); got != cloudinit.MaxUserDataBytes/16 {
		t.Errorf("the provider was given %d packages", got)
	}
}

// TestUp_RetryingAFailedCreateWithTheSameFlags covers the obvious retry after
// a first create failed partway: re-running the same 'up --no-tailscale
// --ssh-allow-cidr ...' creates the VM with the range chosen.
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

// TestUp_RebuildReusesTheChosenAllowCIDR covers a public box whose VM was
// deleted out of band: it is rebuilt for the range it was created for, not
// for this machine's address.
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
