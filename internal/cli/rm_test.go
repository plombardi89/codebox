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

// TestRm_ForgetsABoxItCannotManage covers a box whose state cannot be read,
// which no other path through 'rm' can remove.
func TestRm_ForgetsABoxItCannotManage(t *testing.T) {
	env := newTestEnv(t)

	dir := filepath.Join(env.dataDir, "mybox")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(state.Path(dir), []byte("{not json"), 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}

	if err := env.run("rm", "mybox", "--forget", "--yes"); err != nil {
		t.Fatalf("rm --forget: %v", err)
	}

	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("local state survived (stat error %v)", err)
	}

	if env.provider.deleteCalls != 0 {
		t.Error("--forget called the provider")
	}
}

// TestRm_ForgetListsWhatWasRecorded: --forget lists the recorded cloud
// resources, so they can still be found, and removes the box's SSH config
// entry along with its state.
func TestRm_ForgetListsWhatWasRecorded(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{
		Name: "mybox", Provider: "hetzner", Status: state.StatusUp,
		ProviderData: map[string]string{"server_id": "4242", "firewall_id": "17"},
	})

	if err := sshconfig.WriteBoxEntry(env.dataDir, "mybox", "0123456789abcdef", "192.0.2.1", 2222); err != nil {
		t.Fatalf("WriteBoxEntry: %v", err)
	}

	if err := env.run("rm", "mybox", "--forget", "--yes"); err != nil {
		t.Fatalf("rm --forget: %v", err)
	}

	for _, want := range []string{"hetzner", "server_id: 4242", "firewall_id: 17"} {
		if !strings.Contains(env.errOut.String(), want) {
			t.Errorf("stderr = %q, want it to list %q", env.errOut, want)
		}
	}

	content, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
	if err != nil {
		t.Fatalf("reading ssh_config: %v", err)
	}

	if strings.Contains(string(content), "Host codebox-mybox") {
		t.Error("the forgotten box's SSH config entry was left behind")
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

func TestRm_ForgetOfAMissingBox(t *testing.T) {
	env := newTestEnv(t)

	err := env.run("rm", "nosuchbox", "--forget", "--yes")
	if !errors.Is(err, errNoSuchBox) {
		t.Errorf("error = %v, want errNoSuchBox", err)
	}
}
