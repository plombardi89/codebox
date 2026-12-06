package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/state"
)

// TestRm_ForgetsABoxItCannotManage covers the dead ends 'rm' had no way out
// of: an unreadable state file, or a provider codebox no longer has.
func TestRm_ForgetsABoxItCannotManage(t *testing.T) {
	for name, seed := range map[string]func(t *testing.T, env *testEnv){
		"corrupt state": func(t *testing.T, env *testEnv) {
			t.Helper()

			dir := filepath.Join(env.dataDir, "mybox")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}

			if err := os.WriteFile(state.Path(dir), []byte("{not json"), 0o600); err != nil {
				t.Fatalf("writing state: %v", err)
			}
		},
		"unknown provider": func(t *testing.T, env *testEnv) {
			t.Helper()

			env.writeBox(t, &state.Box{Name: "mybox", Provider: "gone", Status: state.StatusUp})
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			seed(t, env)

			if err := env.run("rm", "mybox", "--forget", "--yes"); err != nil {
				t.Fatalf("rm --forget: %v", err)
			}

			if _, err := os.Stat(filepath.Join(env.dataDir, "mybox")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("local state survived (stat error %v)", err)
			}

			if env.provider.deleteCalls != 0 {
				t.Error("--forget called the provider")
			}
		})
	}
}

func TestRm_ForgetListsWhatWasRecorded(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{
		Name: "mybox", Provider: "hetzner", Status: state.StatusUp,
		ProviderData: map[string]string{"server_id": "4242", "firewall_id": "17"},
	})

	if err := env.run("rm", "mybox", "--forget", "--yes"); err != nil {
		t.Fatalf("rm --forget: %v", err)
	}

	for _, want := range []string{"hetzner", "server_id: 4242", "firewall_id: 17"} {
		if !strings.Contains(env.errOut.String(), want) {
			t.Errorf("stderr = %q, want it to list %q", env.errOut, want)
		}
	}
}

func TestRm_ForgetRequiresConfirmation(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp})

	if err := env.run("rm", "mybox", "--forget"); err == nil {
		t.Fatal("rm --forget proceeded without confirmation")
	}

	if _, err := os.Stat(filepath.Join(env.dataDir, "mybox")); err != nil {
		t.Errorf("local state was removed without confirmation: %v", err)
	}
}

func TestRm_ForgetRemovesTheSSHConfigEntry(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp})

	if err := sshconfig.WriteBoxEntry(env.dataDir, "mybox", "192.0.2.1", 2222); err != nil {
		t.Fatalf("WriteBoxEntry: %v", err)
	}

	if err := env.run("rm", "mybox", "--forget", "--yes"); err != nil {
		t.Fatalf("rm --forget: %v", err)
	}

	content, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
	if err != nil {
		t.Fatalf("reading ssh_config: %v", err)
	}

	if strings.Contains(string(content), "Host codebox-mybox") {
		t.Error("the forgotten box's SSH config entry was left behind")
	}
}

func TestRm_ForgetConflictsWithKeepLocal(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp})

	if err := env.run("rm", "mybox", "--forget", "--keep-local", "--yes"); err == nil {
		t.Error("rm accepted --forget together with --keep-local")
	}
}

func TestRm_ForgetOfAMissingBox(t *testing.T) {
	env := newTestEnv(t)

	err := env.run("rm", "nosuchbox", "--forget", "--yes")
	if !errors.Is(err, errNoSuchBox) {
		t.Errorf("error = %v, want errNoSuchBox", err)
	}
}
