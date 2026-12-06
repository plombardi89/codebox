package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

// fakeDiscoverer adds provider.Discoverer to fakeProvider.
type fakeDiscoverer struct {
	*fakeProvider

	found       []provider.DiscoveredBox
	discoverErr error
}

func (f *fakeDiscoverer) Discover(context.Context, provider.Config) ([]provider.DiscoveredBox, error) {
	return f.found, f.discoverErr
}

// newSyncEnv builds a root command with a Hetzner-like provider and a
// discovering "azure" provider.
func newSyncEnv(t *testing.T, d *fakeDiscoverer) *testEnv {
	t.Helper()

	t.Setenv("PATH", "")

	hetzner := &fakeProvider{name: "hetzner"}

	reg := provider.NewRegistry()
	reg.MustRegister(hetzner)
	reg.MustRegister(d)

	root := NewRootCommand(reg, slog.New(slog.DiscardHandler), new(slog.LevelVar))

	env := &testEnv{
		dataDir:  t.TempDir(),
		root:     root,
		out:      &bytes.Buffer{},
		errOut:   &bytes.Buffer{},
		provider: hetzner,
	}

	root.SetOut(env.out)
	root.SetErr(env.errOut)
	root.SetIn(strings.NewReader(""))

	return env
}

// newPrivateKey returns a fresh OpenSSH PEM private key.
func newPrivateKey(t *testing.T) string {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshaling key: %v", err)
	}

	return string(pem.EncodeToMemory(block))
}

func discovered(t *testing.T, name string) provider.DiscoveredBox {
	t.Helper()

	return provider.DiscoveredBox{
		Box:        &state.Box{Name: name, Provider: "azure", Status: state.StatusUp, IP: "192.0.2.5", SSHPort: 2222},
		PrivateKey: provider.NewSecret(newPrivateKey(t)),
	}
}

func TestSync_AdoptsDiscoveredBoxes(t *testing.T) {
	d := &fakeDiscoverer{fakeProvider: &fakeProvider{name: "azure"}}
	env := newSyncEnv(t, d)
	d.found = []provider.DiscoveredBox{discovered(t, "remote")}

	if err := env.run("sync"); err != nil {
		t.Fatalf("sync: %v", err)
	}

	st, err := state.Load(state.Path(filepath.Join(env.dataDir, "remote")))
	if err != nil {
		t.Fatalf("loading adopted state: %v", err)
	}

	if st.Provider != "azure" {
		t.Errorf("Provider = %q, want azure", st.Provider)
	}

	key, err := os.ReadFile(sshkey.PrivateKeyPath(filepath.Join(env.dataDir, "remote", "ssh")))
	if err != nil {
		t.Fatalf("reading adopted key: %v", err)
	}

	if string(key) != d.found[0].PrivateKey.Reveal() {
		t.Error("adopted private key does not match the discovered one")
	}

	if !strings.Contains(env.out.String(), "remote: synced") {
		t.Errorf("output = %q, want the box reported as synced", env.out.String())
	}
}

// TestSync_NeverReplacesALocalKey is the regression test for a permanent
// lockout: discovery wrote the Azure box's key into the box directory before
// the CLI checked for local state, so a local Hetzner box of the same name --
// whose key exists nowhere else -- lost its private key while sync reported
// it as "already local, skipped".
func TestSync_NeverReplacesALocalKey(t *testing.T) {
	d := &fakeDiscoverer{fakeProvider: &fakeProvider{name: "azure"}}
	env := newSyncEnv(t, d)

	env.writeBox(t, &state.Box{Name: "dev", Provider: "hetzner", Status: state.StatusUp, SSHPort: 2222})

	sshDir := filepath.Join(env.dataDir, "dev", "ssh")
	if err := sshkey.Generate(sshDir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("generating local key: %v", err)
	}

	original, err := os.ReadFile(sshkey.PrivateKeyPath(sshDir))
	if err != nil {
		t.Fatalf("reading local key: %v", err)
	}

	d.found = []provider.DiscoveredBox{discovered(t, "dev")}

	if err := env.run("sync"); err != nil {
		t.Fatalf("sync: %v", err)
	}

	after, err := os.ReadFile(sshkey.PrivateKeyPath(sshDir))
	if err != nil {
		t.Fatalf("reading local key: %v", err)
	}

	if !bytes.Equal(original, after) {
		t.Fatal("sync replaced the private key of an existing local box")
	}

	st, err := state.Load(state.Path(filepath.Join(env.dataDir, "dev")))
	if err != nil {
		t.Fatalf("loading state: %v", err)
	}

	if st.Provider != "hetzner" {
		t.Errorf("local state was replaced: provider = %q", st.Provider)
	}
}

// TestSync_RefusesAKeyWithoutState covers a box directory holding a key but
// no state, as an interrupted 'up' can leave behind. Overwriting the key
// could orphan whatever trusts it, so sync reports the conflict instead.
func TestSync_RefusesAKeyWithoutState(t *testing.T) {
	d := &fakeDiscoverer{fakeProvider: &fakeProvider{name: "azure"}}
	env := newSyncEnv(t, d)

	sshDir := filepath.Join(env.dataDir, "dev", "ssh")
	if err := sshkey.Generate(sshDir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("generating local key: %v", err)
	}

	d.found = []provider.DiscoveredBox{discovered(t, "dev")}

	err := env.run("sync")
	if !errors.Is(err, sshkey.ErrKeyExists) {
		t.Fatalf("sync error = %v, want ErrKeyExists", err)
	}
}

// TestSync_PartialFailureIsReported ensures a box that could not be
// discovered makes the command fail even when others succeeded. Discovery
// used to log such failures and return success, so sync exited 0.
func TestSync_PartialFailureIsReported(t *testing.T) {
	d := &fakeDiscoverer{fakeProvider: &fakeProvider{name: "azure"}}
	env := newSyncEnv(t, d)

	d.found = []provider.DiscoveredBox{discovered(t, "good")}
	d.discoverErr = errors.Join(errors.New("bad1: no key"), errors.New("bad2: no key"))

	err := env.run("sync")
	if err == nil {
		t.Fatal("sync succeeded although two boxes could not be discovered")
	}

	if !strings.Contains(env.out.String(), "Synced 1 new box(es), 0 already local, 2 failed") {
		t.Errorf("summary = %q, want one synced and two failed", env.out.String())
	}

	if _, err := os.Stat(state.Path(filepath.Join(env.dataDir, "good"))); err != nil {
		t.Errorf("the discoverable box was not adopted: %v", err)
	}
}
