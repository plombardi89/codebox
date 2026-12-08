package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

// testEnv is a temporary data directory plus a root command wired to it.
type testEnv struct {
	dataDir  string
	home     string
	root     *cobra.Command
	out      *bytes.Buffer
	errOut   *bytes.Buffer
	provider *fakeProvider
}

// newTestEnv builds a root command with one fake provider, named "hetzner",
// over an empty temporary data directory.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	fake := &fakeProvider{name: "hetzner"}

	env := newTestEnvWith(t, fake)
	env.provider = fake

	return env
}

// newTestEnvWith builds a root command with the given providers over an empty
// temporary data directory, with output captured so assertions can be made on
// what the user would see. The caller sets env.provider.
func newTestEnvWith(t *testing.T, providers ...provider.Provider) *testEnv {
	t.Helper()

	// Keep tests hermetic: with an empty PATH, mutagen.EnsureInstalled fails
	// and the best-effort sync cleanup in down/rm is skipped, so running the
	// suite never starts a mutagen daemon on the developer's machine.
	t.Setenv("PATH", "")

	// 'ssh --user-ssh-config' adds an Include to ~/.ssh/config: it must be
	// the test's own, not the developer's.
	home := t.TempDir()
	t.Setenv("HOME", home)

	reg := provider.NewRegistry()
	for _, p := range providers {
		reg.MustRegister(p)
	}

	root := NewRootCommand(reg, slog.New(slog.DiscardHandler), new(slog.LevelVar))

	env := &testEnv{
		dataDir: shortTempDir(t),
		home:    home,
		root:    root,
		out:     &bytes.Buffer{},
		errOut:  &bytes.Buffer{},
	}

	root.SetOut(env.out)
	root.SetErr(env.errOut)
	// Commands that prompt must see a non-terminal, so they refuse rather
	// than block.
	root.SetIn(strings.NewReader(""))

	return env
}

// shortTempDir returns a temporary directory with a short path. One from
// t.TempDir, named after the test, can be too long a data directory for file
// sync's mutagen daemon, whose socket is in it.
func shortTempDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "cb")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}

	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("removing %s: %v", dir, err)
		}
	})

	return dir
}

// run executes the command tree with --data-dir pointed at the test directory.
func (e *testEnv) run(args ...string) error {
	e.out.Reset()
	e.errOut.Reset()

	e.root.SetArgs(append(args, "--data-dir", e.dataDir))

	return e.root.ExecuteContext(context.Background())
}

// runComplete drives cobra's completion machinery.
//
// The final argument is the word being completed, so --data-dir has to be
// inserted before it rather than appended as run does.
func (e *testEnv) runComplete(args ...string) error {
	e.out.Reset()
	e.errOut.Reset()

	last := args[len(args)-1]
	head := args[:len(args)-1]

	full := append([]string{"__complete"}, head...)
	full = append(full, "--data-dir", e.dataDir, last)

	e.root.SetArgs(full)

	return e.root.ExecuteContext(context.Background())
}

// writeBox seeds a box's state file, and the key pair every box has, unless
// it has one already.
func (e *testEnv) writeBox(t *testing.T, box *state.Box) {
	t.Helper()

	boxDir := filepath.Join(e.dataDir, box.Name)
	if err := os.MkdirAll(boxDir, 0o700); err != nil {
		t.Fatalf("creating box dir: %v", err)
	}

	if err := state.Save(state.Path(boxDir), box, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("saving box: %v", err)
	}

	if err := sshkey.Generate(datadir.SSHDir(e.dataDir, box.Name), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("generating keys: %v", err)
	}
}

// TestLs_EmptyListingAndJSON keeps piped output clean: the guidance for an
// empty listing goes to stderr, and JSON is always an array.
func TestLs_EmptyListingAndJSON(t *testing.T) {
	env := newTestEnv(t)

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	if !strings.Contains(env.errOut.String(), "No codeboxes found") || env.out.Len() != 0 {
		t.Errorf("stdout = %q, stderr = %q; want guidance about creating a box on stderr only", env.out, env.errOut)
	}

	if err := env.run("ls", "--json"); err != nil {
		t.Fatalf("ls --json: %v", err)
	}

	if got := strings.TrimSpace(env.out.String()); got != "[]" {
		t.Errorf("empty JSON listing = %q, want []", got)
	}

	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp, SSHPort: 2222})

	if err := env.run("ls", "--json"); err != nil {
		t.Fatalf("ls --json: %v", err)
	}

	var boxes []state.Box
	if err := json.Unmarshal(env.out.Bytes(), &boxes); err != nil || len(boxes) != 1 || boxes[0].Name != "mybox" {
		t.Errorf("JSON = %s (%v), want one box named mybox", env.out, err)
	}
}

func TestLs_RendersTable(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{
		Name: "mybox", Provider: "hetzner", Status: state.StatusUp, Network: state.NetworkPublic,
		IP: "192.0.2.1", SSHPort: 2222, Image: "fedora-43",
	})

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	out := env.out.String()

	for _, want := range []string{"NAME", "STATUS", "HOST", "mybox", "hetzner", "up", "192.0.2.1", "2222"} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}
}

// TestLs_EmptyFieldsRenderAsDash keeps columns unambiguous.
func TestLs_EmptyFieldsRenderAsDash(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "bare", Provider: "azure", Status: state.StatusDown})

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	line := ""

	for _, l := range strings.Split(env.out.String(), "\n") {
		if strings.HasPrefix(l, "bare") {
			line = l
		}
	}

	if line == "" {
		t.Fatalf("box row not found:\n%s", env.out)
	}

	if strings.Count(line, "-") < 3 {
		t.Errorf("expected empty fields rendered as '-', got: %q", line)
	}
}

// TestMissingBoxErrorIsActionable: a mistyped name is reported as a missing
// box, with a pointer to 'codebox ls'.
func TestMissingBoxErrorIsActionable(t *testing.T) {
	env := newTestEnv(t)

	err := env.run("ssh", "mybx")
	if !errors.Is(err, errNoSuchBox) || !strings.Contains(err.Error(), "codebox ls") {
		t.Errorf("error = %v, want errNoSuchBox suggesting 'codebox ls'", err)
	}
}

// TestNotRunningErrorNamesStatusAndRemedy: the error says what to do.
func TestNotRunningErrorNamesStatusAndRemedy(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "stopped", Provider: "hetzner", Status: state.StatusDown})

	err := env.run("ssh", "stopped")
	if err == nil {
		t.Fatal("ssh to a stopped box returned nil error")
	}

	msg := err.Error()

	if !strings.Contains(msg, state.StatusDown) {
		t.Errorf("error = %q, want it to name the actual status", msg)
	}

	if !strings.Contains(msg, "codebox up stopped") {
		t.Errorf("error = %q, want it to suggest the command that fixes it", msg)
	}
}

// TestDown always asks the provider to stop the box, whatever its cached
// status: a box started from the cloud console or another machine must still
// be stopped, and on Azure a VM that is stopped but still allocated -- and
// billed -- reads as "down" until it is deallocated.
func TestDown(t *testing.T) {
	for name, tt := range map[string]struct {
		recorded, live string
	}{
		"a running box":                     {recorded: state.StatusUp},
		"a stopped box":                     {recorded: state.StatusDown},
		"a stopped box started out of band": {recorded: state.StatusDown, live: state.StatusUp},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: tt.recorded})
			env.provider.liveStatus = tt.live

			if err := env.run("down", "mybox"); err != nil {
				t.Fatalf("down: %v", err)
			}

			if env.provider.downCalls != 1 {
				t.Errorf("provider.Down called %d times, want 1", env.provider.downCalls)
			}

			if st := loadState(t, env, "mybox"); st.Status != state.StatusDown {
				t.Errorf("persisted status = %q, want %q", st.Status, state.StatusDown)
			}
		})
	}
}

// TestDown_ReportsAProviderFailure covers a box recorded as stopped whose
// provider cannot be reached: that is a failure, not "already stopped".
func TestDown_ReportsAProviderFailure(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDown})
	env.provider.err = errFakeProvider

	if err := env.run("down", "mybox"); !errors.Is(err, errFakeProvider) {
		t.Errorf("error = %v, want the provider's failure", err)
	}

	if strings.Contains(env.errOut.String(), "already stopped") {
		t.Errorf("stderr = %q, claims the box is stopped although the provider failed", env.errOut)
	}
}

// TestRm_RefusesWithoutConfirmation guards an irreversible action. With a
// non-terminal stdin it fails rather than block on a prompt that nothing can
// answer.
func TestRm_RefusesWithoutConfirmation(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDown})

	err := env.run("rm", "mybox")
	if err == nil {
		t.Fatal("rm without --yes on a non-terminal returned nil, want a refusal")
	}

	if !strings.Contains(err.Error(), "--yes") {
		t.Errorf("error = %q, want it to mention --yes", err)
	}

	// The box must still exist.
	if _, statErr := os.Stat(filepath.Join(env.dataDir, "mybox")); statErr != nil {
		t.Error("rm removed the box despite refusing to confirm")
	}
}

func TestWaitTimeout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		value   string
		wantSec float64
		wantErr bool
	}{
		{value: "", wantSec: 0},
		{value: "0", wantSec: 0},
		{value: "0m", wantSec: 0},
		{value: "5m", wantSec: 300},
		{value: "bogus", wantErr: true},
		{value: "-5m", wantErr: true},
	}

	for _, tt := range tests {
		t.Run("wait="+tt.value, func(t *testing.T) {
			t.Parallel()

			cmd := &cobra.Command{}
			addWaitFlag(cmd, "")

			if err := cmd.Flags().Set("wait", tt.value); err != nil {
				t.Fatalf("setting flag: %v", err)
			}

			got, err := waitTimeout(cmd)

			if tt.wantErr {
				if err == nil {
					t.Fatalf("waitTimeout(%q) = %v, want an error", tt.value, got)
				}

				return
			}

			if err != nil {
				t.Fatalf("waitTimeout(%q) = %v", tt.value, err)
			}

			if got.Seconds() != tt.wantSec {
				t.Errorf("waitTimeout(%q) = %v, want %vs", tt.value, got, tt.wantSec)
			}
		})
	}
}

// TestParsePathPairs refuses a relative remote path, which mutagen would
// resolve against the remote home, before any session is created.
func TestParsePathPairs(t *testing.T) {
	t.Parallel()

	pairs, err := parsePathPairs([]string{"/home/me/project:/home/dev/project"})
	if err != nil || len(pairs) != 1 || pairs[0] != (pathPair{local: "/home/me/project", remote: "/home/dev/project"}) {
		t.Errorf("parsePathPairs = (%+v, %v), want the one pair", pairs, err)
	}

	if _, err := parsePathPairs([]string{"/home/me/a:/home/dev/a", "/home/me/b:relative"}); err == nil {
		t.Error("a relative remote path was accepted")
	}
}

// TestRm_DeletesRemoteAndLocal covers the whole irreversible path.
func TestRm_DeletesRemoteAndLocal(t *testing.T) {
	env := newTestEnvWithBox(t)

	if err := env.run("rm", "mybox", "--yes"); err != nil {
		t.Fatalf("rm: %v", err)
	}

	if env.provider.deleteCalls != 1 {
		t.Errorf("provider.Delete called %d times, want 1", env.provider.deleteCalls)
	}

	if _, err := os.Stat(filepath.Join(env.dataDir, "mybox")); !os.IsNotExist(err) {
		t.Error("rm left the local box directory behind")
	}
}

// TestRm_KeepLocalRetainsState covers the deliberate exception, which still
// deletes the cloud resources and marks the box deleted.
func TestRm_KeepLocalRetainsState(t *testing.T) {
	env := newTestEnv(t)

	box := &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDown}
	box.AddTTLGrant("203.0.113.7/32", time.Now().Add(time.Hour))
	env.writeBox(t, box)

	if err := env.run("rm", "mybox", "--yes", "--keep-local"); err != nil {
		t.Fatalf("rm --keep-local: %v", err)
	}

	if env.provider.deleteCalls != 1 {
		t.Errorf("provider.Delete called %d times, want 1", env.provider.deleteCalls)
	}

	if _, err := os.Stat(filepath.Join(env.dataDir, "mybox")); err != nil {
		t.Errorf("--keep-local removed the local directory: %v", err)
	}

	if st, err := state.Load(state.Path(filepath.Join(env.dataDir, "mybox"))); err != nil ||
		st.Status != state.StatusDeleted || len(st.TTLGrants) != 0 {
		t.Errorf("state = (%+v, %v), want the box marked deleted, with no TTL grants on its firewall", st, err)
	}
}

// TestRm_OfADeletedBoxSkipsTheCloud covers 'rm' after 'rm --keep-local':
// there is nothing left in the cloud to delete.
func TestRm_OfADeletedBoxSkipsTheCloud(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDeleted})

	if err := env.run("rm", "mybox", "--yes"); err != nil {
		t.Fatalf("rm: %v", err)
	}

	if env.provider.deleteCalls != 0 {
		t.Error("the provider was asked to delete a box with no cloud resources")
	}

	if _, err := os.Stat(filepath.Join(env.dataDir, "mybox")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("local state was not removed (stat error %v)", err)
	}
}

// TestRm_FailedDeleteSavesProgress ensures a retry starts from what is left:
// IDs cleared for the resources that were deleted must reach the disk.
func TestRm_FailedDeleteSavesProgress(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{
		Name: "mybox", Provider: "hetzner", Status: state.StatusDown,
		ProviderData: map[string]string{"server_id": "1", "firewall_id": "2"},
	})

	env.provider.err = errFakeProvider
	env.provider.deleteClears = []string{"server_id"}

	if err := env.run("rm", "mybox", "--yes"); err == nil {
		t.Fatal("rm succeeded although the delete failed")
	}

	st := loadState(t, env, "mybox")

	if _, ok := st.ProviderData["server_id"]; ok {
		t.Error("the deleted server's ID was not saved as cleared")
	}

	if st.ProviderData["firewall_id"] != "2" {
		t.Error("the remaining firewall's ID was lost")
	}
}

// TestLs_RefreshQueriesProvider: --refresh asks the provider instead of
// trusting the cached state.
func TestLs_RefreshQueriesProvider(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp, SSHPort: 2222})

	if err := env.run("ls", "--refresh"); err != nil {
		t.Fatalf("ls --refresh: %v", err)
	}

	if env.provider.statusCalls != 1 {
		t.Errorf("provider.Status called %d times, want 1", env.provider.statusCalls)
	}
}

// TestLs_RefreshFailureDoesNotHideOtherBoxes keeps one unreachable cloud from
// breaking the whole listing.
func TestLs_RefreshFailureDoesNotHideOtherBoxes(t *testing.T) {
	env := newTestEnv(t)
	env.provider.err = errFakeProvider
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp})

	if err := env.run("ls", "--refresh"); err != nil {
		t.Fatalf("ls --refresh returned an error for one failing box: %v", err)
	}

	if !strings.Contains(env.out.String(), "mybox") {
		t.Errorf("listing omitted the box whose refresh failed:\n%s", env.out)
	}

	if !strings.Contains(env.out.String(), state.StatusUnknown) {
		t.Errorf("box with a failed refresh was not marked unknown:\n%s", env.out)
	}
}

// TestUp_ConcurrentRunsAreRejected guards against two 'up' runs each
// creating a VM and the second orphaning the first. The lock fails fast
// rather than queueing.
func TestUp_ConcurrentRunsAreRejected(t *testing.T) {
	env := newTestEnv(t)

	unlock, err := state.LockBox(env.dataDir, "mybox")
	if err != nil {
		t.Fatalf("taking the lock: %v", err)
	}

	defer func() {
		if err := unlock(); err != nil {
			t.Errorf("unlock: %v", err)
		}
	}()

	err = env.run("up", "mybox", "--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24")
	if err == nil {
		t.Fatal("up proceeded while another process held the box lock")
	}

	if env.provider.upCalls != 0 {
		t.Error("up called the provider despite failing to acquire the lock")
	}
}

// TestBoxNameCompletion offers the existing names that match what is typed.
func TestBoxNameCompletion(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "alpha", Provider: "hetzner", Status: state.StatusUp})
	env.writeBox(t, &state.Box{Name: "beta", Provider: "hetzner", Status: state.StatusDown})

	for typed, want := range map[string][]string{"": {"alpha", "beta"}, "al": {"alpha"}} {
		if err := env.runComplete("ssh", typed); err != nil {
			t.Fatalf("completion: %v", err)
		}

		for _, name := range []string{"alpha", "beta"} {
			if offered := strings.Contains(env.out.String(), name); offered != slices.Contains(want, name) {
				t.Errorf("completing %q: %s offered = %v:\n%s", typed, name, offered, env.out)
			}
		}
	}
}

// TestUp_PersistsResourceIDsWhenProviderFails guards against a billed
// orphan. Providers write each resource identifier into Request.Box as soon
// as that resource exists, so a failure partway through creation -- or an
// interrupt -- must still leave those identifiers on disk.
func TestUp_PersistsResourceIDsWhenProviderFails(t *testing.T) {
	for name, providerErr := range map[string]error{
		"failure":      errFakeProvider,
		"cancellation": context.Canceled,
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.err = providerErr
			env.provider.idsBeforeFailure = map[string]string{"server_id": "12345", "firewall_id": "678"}

			if err := env.run("up", "mybox", "--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24"); err == nil {
				t.Fatal("up returned nil despite the provider failing")
			}

			st := loadState(t, env, "mybox")

			if !maps.Equal(st.ProviderData, env.provider.idsBeforeFailure) {
				t.Errorf("ProviderData = %v, want %v; the VM is running with no local record of it",
					st.ProviderData, env.provider.idsBeforeFailure)
			}

			// The box remains flagged as mid-provision so it is visibly not ready.
			if st.Status != state.StatusProvisioning {
				t.Errorf("status = %q, want %q", st.Status, state.StatusProvisioning)
			}
		})
	}
}

// TestLs_RefreshSkipsABusyBox ensures a refresh never saves over a box that
// another command is changing.
func TestLs_RefreshSkipsABusyBox(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp, SSHPort: 2222})

	unlock, err := state.LockBox(env.dataDir, "mybox")
	if err != nil {
		t.Fatalf("taking the lock: %v", err)
	}

	defer func() { _ = unlock() }()

	if err := env.run("ls", "--refresh"); err != nil {
		t.Fatalf("ls --refresh: %v", err)
	}

	if env.provider.statusCalls != 0 {
		t.Error("a locked box was refreshed")
	}

	if !strings.Contains(env.out.String(), statusBusy) {
		t.Errorf("listing = %q, want the locked box shown as busy", env.out)
	}
}

// TestLsRefresh_RecordsChangesNotLooks: a refresh that finds a box as
// recorded saves nothing, and one that finds it changed keeps the time it
// was last updated, so that two machines refreshing it agree.
func TestLsRefresh_RecordsChangesNotLooks(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	path := state.Path(filepath.Join(env.dataDir, "mybox"))
	before := readTestFile(t, path)
	updated := loadState(t, env, "mybox").UpdatedAt

	if err := env.run("ls", "--refresh"); err != nil {
		t.Fatal(err)
	}

	if after := readTestFile(t, path); after != before {
		t.Errorf("a refresh that found nothing new rewrote the state:\n%s\nwas\n%s", after, before)
	}

	env.provider.liveStatus = state.StatusDown

	if err := env.run("ls", "--refresh"); err != nil {
		t.Fatal(err)
	}

	if st := loadState(t, env, "mybox"); st.Status != state.StatusDown || !st.UpdatedAt.Equal(updated) {
		t.Errorf("status %s, updated %v; want down, updated %v", st.Status, st.UpdatedAt, updated)
	}
}

// TestLsRefresh_LeavesABoxOnAnotherMachine: a box only another machine's
// provider can look up is listed as recorded, not as unknown.
func TestLsRefresh_LeavesABoxOnAnotherMachine(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	env.provider.err = fmt.Errorf("a podman container on desk: %w", provider.ErrOtherMachine)

	if err := env.run("ls", "--refresh"); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(env.out.String(), "mybox  up") {
		t.Errorf("ls printed %q, want mybox up, as recorded", env.out)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return string(data)
}

func TestLs_RefreshStopsWhenInterrupted(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp, SSHPort: 2222})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	env.root.SetArgs([]string{"ls", "--refresh", "--data-dir", env.dataDir})

	if err := env.root.ExecuteContext(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("ls --refresh error = %v, want context.Canceled", err)
	}

	if env.provider.statusCalls != 0 {
		t.Error("the refresh carried on after the interrupt")
	}
}

func TestDown_RefusesADeletedBox(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDeleted})

	err := env.run("down", "mybox")
	if err == nil || !strings.Contains(err.Error(), "no cloud resources") {
		t.Errorf("error = %v, want the deleted box refused", err)
	}

	if env.provider.downCalls != 0 || env.provider.statusCalls != 0 {
		t.Error("the provider was called for a box with no cloud resources")
	}
}

// TestProviderRequestsCarryThePublicKey: a provider checks an existing box's
// resources against the box's key before acting on them, and refuses to
// touch them without it. Every request for an existing box carries the key
// and its ID, whichever command builds it.
func TestProviderRequestsCarryThePublicKey(t *testing.T) {
	for name, tt := range map[string]struct {
		args     []string
		requests func(f *fakeProvider) []provider.Request
	}{
		"down": {
			args:     []string{"down", "mybox"},
			requests: func(f *fakeProvider) []provider.Request { return f.downRequests },
		},
		"up resuming a box": {
			args:     []string{"up", "mybox", "--wait", "0"},
			requests: func(f *fakeProvider) []provider.Request { return f.upRequests },
		},
		"ls --refresh": {
			args:     []string{"ls", "--refresh"},
			requests: func(f *fakeProvider) []provider.Request { return f.statusRequests },
		},
		"up --recreate": {
			args: []string{"up", "mybox", "--recreate", "--yes", "--wait", "0"},
			requests: func(f *fakeProvider) []provider.Request {
				return slices.Concat(f.destroyRequests, f.upRequests)
			},
		},
		"rm": {
			args:     []string{"rm", "mybox", "--yes"},
			requests: func(f *fakeProvider) []provider.Request { return f.deleteRequests },
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnvWithBox(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			pub, err := sshkey.ReadPublicKey(datadir.SSHDir(env.dataDir, "mybox"))
			if err != nil {
				t.Fatalf("reading public key: %v", err)
			}

			if err := env.run(tt.args...); err != nil {
				t.Fatalf("%v: %v", tt.args, err)
			}

			reqs := tt.requests(env.provider)
			if len(reqs) == 0 {
				t.Fatalf("%v made no provider request", tt.args)
			}

			keyID, err := provider.KeyID(pub)
			if err != nil {
				t.Fatalf("KeyID: %v", err)
			}

			for i, req := range reqs {
				if req.SSHPublicKey != pub || req.KeyID != keyID {
					t.Errorf("request %d carries public key %q, key ID %q, want the box's: %q, %q",
						i, req.SSHPublicKey, req.KeyID, pub, keyID)
				}
			}
		})
	}
}

// TestProviderRequests_DeriveAMissingPublicKey: a box is identified by its
// key pair, and a public key file that is missing or does not parse is no
// reason to lose track of it. The key is derived from the private key.
func TestProviderRequests_DeriveAMissingPublicKey(t *testing.T) {
	for name, damage := range map[string]func(path string) error{
		"missing":    os.Remove,
		"unreadable": func(path string) error { return os.WriteFile(path, []byte("not a key"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnvWithBox(t)
			sshDir := datadir.SSHDir(env.dataDir, "mybox")

			pub, err := sshkey.ReadPublicKey(sshDir)
			if err != nil {
				t.Fatalf("reading public key: %v", err)
			}

			keyID, err := provider.KeyID(pub)
			if err != nil {
				t.Fatalf("KeyID: %v", err)
			}

			if err := damage(sshkey.PublicKeyPath(sshDir)); err != nil {
				t.Fatalf("damaging the public key: %v", err)
			}

			if err := env.run("down", "mybox"); err != nil {
				t.Fatalf("down: %v", err)
			}

			if req := env.provider.downRequests[0]; req.SSHPublicKey != pub || req.KeyID != keyID {
				t.Errorf("request carries public key %q, key ID %q, want the box's: %q, %q",
					req.SSHPublicKey, req.KeyID, pub, keyID)
			}
		})
	}
}

// TestCommands_RefuseABoxWithoutAUsableKeyPair: without its key pair,
// codebox cannot tell the box's cloud resources from those of a box of the
// same name on another machine, so no command acts on them. The error says
// so, and how to drop the local record; 'ls --refresh' shows the box's status
// as unknown instead.
func TestCommands_RefuseABoxWithoutAUsableKeyPair(t *testing.T) {
	for _, args := range [][]string{
		{"up", "mybox", "--wait", "0"},
		{"down", "mybox"},
		{"rm", "mybox", "--yes"},
		{"firewall", "ls", "mybox"},
		{"firewall", "allow", "mybox", "203.0.113.7"},
		{"firewall", "revoke", "mybox", "--all"},
	} {
		t.Run(strings.Join(args[:len(args)-1], " "), func(t *testing.T) {
			env := newTestEnv(t)
			fw := env.provider

			writeExistingBox(t, env, tailnetBox(state.StatusUp))
			removeKeyPair(t, env, "mybox")

			err := env.run(args...)
			if err == nil || !strings.Contains(err.Error(), "no usable key pair") ||
				!strings.Contains(err.Error(), "codebox rm mybox --forget") {
				t.Fatalf("%v: error = %v, want the box refused for want of its key pair", args, err)
			}

			if f := env.provider; f.upCalls+f.downCalls+f.deleteCalls+f.statusCalls+len(fw.Requests()) != 0 {
				t.Errorf("%v called the provider", args)
			}
		})
	}

	t.Run("ls --refresh", func(t *testing.T) {
		env := newTestEnvWithBox(t)
		removeKeyPair(t, env, "mybox")

		if err := env.run("ls", "--refresh"); err != nil {
			t.Fatalf("ls --refresh: %v", err)
		}

		if env.provider.statusCalls != 0 || !strings.Contains(env.out.String(), state.StatusUnknown) {
			t.Errorf("status calls = %d, listing:\n%s\nwant the box shown unknown without asking the provider",
				env.provider.statusCalls, env.out)
		}
	})
}

// removeKeyPair deletes a box's key pair.
func removeKeyPair(t *testing.T, env *testEnv, name string) {
	t.Helper()

	sshDir := datadir.SSHDir(env.dataDir, name)

	for _, path := range []string{sshkey.PrivateKeyPath(sshDir), sshkey.PublicKeyPath(sshDir)} {
		if err := os.Remove(path); err != nil {
			t.Fatalf("removing %s: %v", path, err)
		}
	}
}

// TestCommands_RefuseAStateNamingAnotherBox covers a box directory holding a
// state file copied from another box: acting on it would read and write the
// other box's keys and state, which paths built from the recorded name lead
// to.
func TestCommands_RefuseAStateNamingAnotherBox(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp})

	copied := filepath.Join(env.dataDir, "copy")
	if err := os.MkdirAll(copied, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	data, err := os.ReadFile(state.Path(filepath.Join(env.dataDir, "mybox")))
	if err != nil {
		t.Fatalf("reading state: %v", err)
	}

	if err := os.WriteFile(state.Path(copied), data, 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}

	if err := env.run("down", "copy"); err == nil || !strings.Contains(err.Error(), `"mybox"`) {
		t.Errorf("error = %v, want the mismatched name reported", err)
	}

	if env.provider.downCalls != 0 {
		t.Error("the provider was called for a box whose state names another")
	}

	// The way out the error points to, which leaves the other box alone.
	if err := env.run("rm", "copy", "--forget", "--yes"); err != nil {
		t.Fatalf("rm --forget: %v", err)
	}

	if st := loadState(t, env, "mybox"); st.Name != "mybox" {
		t.Errorf("the original box's state = %+v, want it untouched", st)
	}
}

// TestCommands_ExplainARefusal: a provider refuses to act on a box whose
// recorded resources are another box's, or of which none exist. Every
// command that acts on them reports it the same way, with what can be done
// about it, and changes nothing locally.
func TestCommands_ExplainARefusal(t *testing.T) {
	for name, tt := range map[string]struct {
		err  error
		want []string
	}{
		"not owned": {
			err:  fmt.Errorf("server 1: %w", provider.ErrNotOwned),
			want: []string{"marked as the box's own", "codebox rm mybox --forget"},
		},
		"nothing found": {
			err:  fmt.Errorf("server 1, firewall 2: %w", provider.ErrNothingFound),
			want: []string{"credentials", "codebox up mybox --recreate", "codebox rm mybox --forget"},
		},
	} {
		for _, args := range [][]string{
			{"up", "mybox", "--wait", "0"},
			{"down", "mybox"},
			{"rm", "mybox", "--yes"},
			{"firewall", "ls", "mybox"},
			{"firewall", "allow", "mybox", "203.0.113.7"},
			{"firewall", "revoke", "mybox", "203.0.113.7"},
			{"firewall", "revoke", "mybox", "--all"},
		} {
			t.Run(name+"/"+strings.Join(args, " "), func(t *testing.T) {
				env, fw := newFirewallEnv(t)
				fw.err = tt.err

				before := loadState(t, env, "mybox")

				err := env.run(args...)
				if !errors.Is(err, tt.err) {
					t.Fatalf("%v: error = %v, want the provider's refusal", args, err)
				}

				for _, want := range tt.want {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("%v: error = %v, want it to mention %q", args, err, want)
					}
				}

				if after := loadState(t, env, "mybox"); after.Status != before.Status {
					t.Errorf("%v: status = %q, want %q kept", args, after.Status, before.Status)
				}
			})
		}
	}
}

// TestUp_RecreateWhenNothingIsFound: '--recreate' is how a box none of whose
// recorded resources exist is created afresh, so DestroyVM finding nothing
// is no reason to stop. A VM that is another box's is, and it is said why.
func TestUp_RecreateWhenNothingIsFound(t *testing.T) {
	for name, tt := range map[string]struct {
		destroyErr  error
		wantCreated bool
	}{
		"nothing found": {destroyErr: fmt.Errorf("server 1: %w", provider.ErrNothingFound), wantCreated: true},
		"not owned":     {destroyErr: fmt.Errorf("server 1: %w", provider.ErrNotOwned)},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnvWithBox(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			env.provider.destroyErr = tt.destroyErr

			err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0")

			if created := env.provider.upCalls == 1; created != tt.wantCreated {
				t.Fatalf("up --recreate: error = %v, VM created = %v, want %v", err, created, tt.wantCreated)
			}

			if !tt.wantCreated && (err == nil || !strings.Contains(err.Error(), "codebox rm mybox --forget")) {
				t.Errorf("error = %v, want the refusal explained", err)
			}

			if tt.wantCreated && err != nil {
				t.Errorf("up --recreate: %v", err)
			}
		})
	}
}
