package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// tailnetOnly is a provider whose boxes are reachable only over the tailnet,
// with no public address and so no cloud firewall. Embedding the
// provider.Provider interface hides the fake's OpenFirewall.
type tailnetOnly struct{ provider.Provider }

// newTailnetOnlyEnv builds a test environment whose one provider, "local",
// has no cloud firewall.
func newTailnetOnlyEnv(t *testing.T) *testEnv {
	t.Helper()

	fake := &fakeProvider{name: "local"}

	env := newTestEnvWith(t, tailnetOnly{fake})
	env.provider = fake

	return env
}

func localBox() *state.Box {
	return &state.Box{
		Name: "mybox", Provider: "local", Status: state.StatusUp, Network: state.NetworkTailscale,
		ProviderData: map[string]string{"container_id": "c1"}, VMID: "c1",
	}
}

// TestFirewall_RefusedWithoutACloudFirewall: a box whose provider gives it no
// public address has no firewall to list or change, so every firewall command
// says so, and records nothing.
func TestFirewall_RefusedWithoutACloudFirewall(t *testing.T) {
	for name, args := range map[string][]string{
		"ls":           {"firewall", "ls", "mybox"},
		"allow":        {"firewall", "allow", "mybox", "203.0.113.7"},
		"allow --ttl":  {"firewall", "allow", "mybox", "203.0.113.7", "--ttl", "1h"},
		"revoke":       {"firewall", "revoke", "mybox", "203.0.113.7"},
		"revoke --all": {"firewall", "revoke", "mybox", "--all"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTailnetOnlyEnv(t)
			writeExistingBox(t, env, localBox())

			err := env.run(args...)
			if !errors.Is(err, errNoFirewall) {
				t.Fatalf("error = %v, want errNoFirewall", err)
			}

			if !strings.Contains(err.Error(), "only over the tailnet") {
				t.Errorf("error %q does not say how the box is reached", err)
			}

			if st := loadState(t, env, "mybox"); len(st.TTLGrants) != 0 {
				t.Errorf("a refused command recorded grants %v", st.TTLGrants)
			}
		})
	}
}

// TestUp_NoTailscaleRefusedWithoutACloudFirewall: a box reached over its
// public address relies on a firewall admitting only the chosen source, so a
// provider without one refuses --no-tailscale, before anything is made or
// destroyed.
func TestUp_NoTailscaleRefusedWithoutACloudFirewall(t *testing.T) {
	noTailscale := []string{"--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24", "--wait", "0"}

	t.Run("new box", func(t *testing.T) {
		env := newTailnetOnlyEnv(t)

		err := env.run(append([]string{"up", "newbox", "--provider", "local"}, noTailscale...)...)
		if !errors.Is(err, errNoFirewall) {
			t.Fatalf("error = %v, want errNoFirewall", err)
		}

		if _, err := os.Stat(filepath.Join(env.dataDir, "newbox")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("box directory exists after a refused create (stat error %v)", err)
		}

		if env.provider.upCalls != 0 {
			t.Error("the provider was asked to create the box")
		}
	})

	t.Run("rebuild", func(t *testing.T) {
		env := newTailnetOnlyEnv(t)
		writeExistingBox(t, env, localBox())

		err := env.run(append([]string{"up", "mybox", "--recreate", "--yes"}, noTailscale...)...)
		if !errors.Is(err, errNoFirewall) {
			t.Fatalf("error = %v, want errNoFirewall", err)
		}

		if env.provider.destroyVMCalls != 0 || env.provider.upCalls != 0 {
			t.Errorf("destroy=%d up=%d, want nothing destroyed or created",
				env.provider.destroyVMCalls, env.provider.upCalls)
		}

		if st := loadState(t, env, "mybox"); st.Network != state.NetworkTailscale {
			t.Errorf("Network = %q, want the box left on the tailnet", st.Network)
		}
	})
}

// TestUp_TailnetBoxWithoutACloudFirewall: a provider without a firewall
// creates tailnet boxes as any other does. It is given the auth key and the
// profile's packages, for a provider that sets the box up itself.
func TestUp_TailnetBoxWithoutACloudFirewall(t *testing.T) {
	env := newTailnetOnlyEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	writeProfile(t, env, "python", "packages:\n  - python3\n")

	if err := env.run("up", "newbox", "--provider", "local", "--profile", "python", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if pkgs := env.provider.upRequests[0].ExtraPackages; !slices.Equal(pkgs, []string{"python3"}) {
		t.Errorf("the provider was given the packages %q, want the profile's", pkgs)
	}

	if env.provider.upCalls != 1 {
		t.Errorf("up calls = %d, want 1", env.provider.upCalls)
	}

	if key := env.provider.upRequests[0].TailscaleAuthKey.Reveal(); key != testAuthKey {
		t.Errorf("the provider was given the auth key %q, want %q", key, testAuthKey)
	}

	if st := loadState(t, env, "newbox"); st.Network != state.NetworkTailscale || st.Provider != "local" {
		t.Errorf("box recorded as %s on %q, want a tailnet box on local", st.Network, st.Provider)
	}
}

// TestPublic_RefusedWithoutACloudFirewall: --public connects to the box's
// public address, which a box of a provider without a firewall does not
// have. The refusal says how the box is reached, before anything is run.
func TestPublic_RefusedWithoutACloudFirewall(t *testing.T) {
	for _, args := range [][]string{
		{"ssh", "mybox", "--public"},
		{"ssh", "mybox", "--public", "--manual"},
		{"opencode", "mybox", "--public"},
		{"auth", "github", "mybox", "--public"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			env := newTailnetOnlyEnv(t)
			writeExistingBox(t, env, localBox())

			stubExecSSH(t, func(args []string) { t.Errorf("ssh was run: %q", args) })

			err := env.run(args...)
			if !errors.Is(err, errNoFirewall) || !strings.Contains(err.Error(), "only over the tailnet") {
				t.Errorf("error = %v, want errNoFirewall, saying how the box is reached", err)
			}

			if out := env.out.String(); out != "" {
				t.Errorf("printed %q", out)
			}
		})
	}
}
