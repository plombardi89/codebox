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

	if err := sshconfig.WriteBoxEntry(env.dataDir, "mybox", "0123456789abcdef", "192.0.2.1", sshconfig.Access{Port: 2222}); err != nil {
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

// TestRm_ForgetRefusesADirectoryThatIsNotABox covers --forget pointed at the
// wrong data directory, a project's say, where a directory of the box's name
// is the project's own. It holds neither a state file nor a key pair, so
// nothing says it is a box's, and it is left as it is, all of it.
func TestRm_ForgetRefusesADirectoryThatIsNotABox(t *testing.T) {
	for name, files := range map[string][]string{
		"a project's directory":         {"main.go", "pkg/util.go"},
		"an ssh directory with no keys": {"ssh/known_hosts", "notes.txt"},
		"directories named as a box's files": {
			"state.json/a", "ssh/id_ed25519/b", "ssh/id_ed25519.pub/c",
		},
		"an empty directory": nil,
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			dir := filepath.Join(env.dataDir, "src")

			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}

			for _, f := range files {
				path := filepath.Join(dir, f)

				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatalf("mkdir: %v", err)
				}

				if err := os.WriteFile(path, []byte("keep me\n"), 0o600); err != nil {
					t.Fatalf("writing %s: %v", f, err)
				}
			}

			err := env.run("rm", "src", "--forget", "--yes")
			if err == nil || !strings.Contains(err.Error(), dir) {
				t.Fatalf("rm --forget = %v, want an error naming %s", err, dir)
			}

			for _, f := range files {
				if data, err := os.ReadFile(filepath.Join(dir, f)); err != nil || string(data) != "keep me\n" {
					t.Errorf("%s = (%q, %v), want it left as it was", f, data, err)
				}
			}

			if _, err := os.Stat(dir); err != nil {
				t.Errorf("the directory was removed: %v", err)
			}
		})
	}
}

// TestRm_ForgetOfAnUnreadableDirectory: a directory that cannot be looked
// into cannot show it is a box's, and is not removed.
func TestRm_ForgetOfAnUnreadableDirectory(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads any directory")
	}

	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp})

	dir := filepath.Join(env.dataDir, "mybox")

	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Errorf("chmod: %v", err)
		}
	})

	if err := env.run("rm", "mybox", "--forget", "--yes"); err == nil || !strings.Contains(err.Error(), dir) {
		t.Errorf("rm --forget = %v, want an error naming %s", err, dir)
	}

	if _, err := os.Stat(dir); err != nil {
		t.Errorf("the directory was removed: %v", err)
	}
}

// TestRm_ForgetsABoxWithOnlyItsKeys covers a box directory with no state
// file, but the box's key pair, or half of it: it is a box's, and --forget
// removes it.
func TestRm_ForgetsABoxWithOnlyItsKeys(t *testing.T) {
	for name, remove := range map[string][]string{
		"the key pair":         nil,
		"only the public key":  {"id_ed25519"},
		"only the private key": {"id_ed25519.pub"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp})

			dir := filepath.Join(env.dataDir, "mybox")

			if err := os.Remove(state.Path(dir)); err != nil {
				t.Fatalf("removing the state file: %v", err)
			}

			for _, f := range remove {
				if err := os.Remove(filepath.Join(dir, "ssh", f)); err != nil {
					t.Fatalf("removing %s: %v", f, err)
				}
			}

			if err := env.run("rm", "mybox", "--forget", "--yes"); err != nil {
				t.Fatalf("rm --forget: %v", err)
			}

			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the box's directory survived (stat error %v)", err)
			}
		})
	}
}
