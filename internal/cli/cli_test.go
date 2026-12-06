package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// testEnv is a temporary data directory plus a root command wired to it.
type testEnv struct {
	dataDir  string
	root     *cobra.Command
	out      *bytes.Buffer
	errOut   *bytes.Buffer
	provider *fakeProvider
}

// newTestEnv builds a root command over an empty temporary data directory,
// with output captured so assertions can be made on what the user would see.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	// Keep tests hermetic: with an empty PATH, mutagen.EnsureInstalled fails
	// and the best-effort sync cleanup in down/rm is skipped, so running the
	// suite never starts a mutagen daemon on the developer's machine.
	t.Setenv("PATH", "")

	// Never reach for a real box over the network: tests that care about
	// leaving the tailnet stub this themselves.
	origLogout := logoutTailnet
	logoutTailnet = func(context.Context, *state.Box, string, *slog.Logger) error { return nil }

	t.Cleanup(func() { logoutTailnet = origLogout })

	dataDir := t.TempDir()

	fake := &fakeProvider{name: "hetzner"}

	reg := provider.NewRegistry()
	reg.MustRegister(fake)

	levelVar := new(slog.LevelVar)
	root := NewRootCommand(reg, slog.New(slog.DiscardHandler), levelVar)

	env := &testEnv{
		dataDir:  dataDir,
		root:     root,
		out:      &bytes.Buffer{},
		errOut:   &bytes.Buffer{},
		provider: fake,
	}

	root.SetOut(env.out)
	root.SetErr(env.errOut)
	// Commands that prompt must see a non-terminal, so they refuse rather
	// than block.
	root.SetIn(strings.NewReader(""))

	return env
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

// writeBox seeds a box's state file.
func (e *testEnv) writeBox(t *testing.T, box *state.Box) {
	t.Helper()

	boxDir := filepath.Join(e.dataDir, box.Name)
	if err := os.MkdirAll(boxDir, 0o700); err != nil {
		t.Fatalf("creating box dir: %v", err)
	}

	if err := state.Save(state.Path(boxDir), box, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("saving box: %v", err)
	}
}

func TestLs_EmptyPrintsGuidance(t *testing.T) {
	env := newTestEnv(t)

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	// Guidance belongs on stderr so it cannot contaminate a pipeline.
	if !strings.Contains(env.errOut.String(), "No codeboxes found") {
		t.Errorf("stderr = %q, want guidance about creating a box", env.errOut)
	}

	if env.out.Len() != 0 {
		t.Errorf("stdout = %q, want empty for an empty listing", env.out)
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

// TestLs_PrefersTailnetHost covers the Tailscale-first model: a box on a
// tailnet is reached by name, not by public IP.
func TestLs_PrefersTailnetHost(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{
		Name: "mybox", Provider: "hetzner", Status: state.StatusUp,
		IP: "192.0.2.1", TailscaleHost: "codebox-mybox", SSHPort: 2222,
	})

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	if !strings.Contains(env.out.String(), "codebox-mybox") {
		t.Errorf("HOST column did not show the tailnet name:\n%s", env.out)
	}
}

// TestLs_EmptyFieldsRenderAsDash keeps columns unambiguous. Previously only
// Profile did this, leaving ragged blanks for stopped boxes with no IP.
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

func TestLs_JSON(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp, SSHPort: 2222})

	if err := env.run("ls", "--json"); err != nil {
		t.Fatalf("ls --json: %v", err)
	}

	var boxes []state.Box
	if err := json.Unmarshal(env.out.Bytes(), &boxes); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, env.out)
	}

	if len(boxes) != 1 || boxes[0].Name != "mybox" {
		t.Errorf("JSON = %+v, want one box named mybox", boxes)
	}
}

// TestLs_JSONEmptyIsArray lets consumers iterate unconditionally rather than
// having to special-case null.
func TestLs_JSONEmptyIsArray(t *testing.T) {
	env := newTestEnv(t)

	if err := env.run("ls", "--json"); err != nil {
		t.Fatalf("ls --json: %v", err)
	}

	var boxes []state.Box
	if err := json.Unmarshal(env.out.Bytes(), &boxes); err != nil {
		t.Fatalf("empty output is not valid JSON: %v\n%s", err, env.out)
	}

	if boxes == nil && strings.TrimSpace(env.out.String()) != "[]" {
		t.Errorf("empty listing = %q, want []", env.out)
	}
}

// TestLs_IgnoresNonBoxDirectories covers a persistent wart: ls warned about
// the profiles directory on every invocation once a user created a profile.
func TestLs_IgnoresNonBoxDirectories(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "real", Provider: "hetzner", Status: state.StatusUp})

	for _, dir := range []string{"profiles", ".locks"} {
		if err := os.MkdirAll(filepath.Join(env.dataDir, dir), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	for _, noisy := range []string{"profiles", ".locks"} {
		if strings.Contains(env.out.String(), noisy) || strings.Contains(env.errOut.String(), noisy) {
			t.Errorf("ls mentioned the non-box entry %q:\nstdout=%s\nstderr=%s", noisy, env.out, env.errOut)
		}
	}
}

// TestMissingBoxErrorIsActionable replaces three layers of wrapped path detail
// with something a user can act on.
func TestMissingBoxErrorIsActionable(t *testing.T) {
	for _, cmdName := range []string{"ssh", "down", "opencode"} {
		t.Run(cmdName, func(t *testing.T) {
			env := newTestEnv(t)

			err := env.run(cmdName, "mybx")
			if err == nil {
				t.Fatalf("%s on a missing box returned nil error", cmdName)
			}

			msg := err.Error()

			if !strings.Contains(msg, "no such codebox") {
				t.Errorf("error = %q, want it to say the box does not exist", msg)
			}

			if !strings.Contains(msg, "codebox ls") {
				t.Errorf("error = %q, want it to suggest 'codebox ls'", msg)
			}

			if strings.Contains(msg, "state.json") {
				t.Errorf("error = %q, want it to hide the state file path", msg)
			}
		})
	}
}

// TestNotRunningErrorNamesStatusAndRemedy replaces a bare
// "codebox X is not running" with something that says what to do.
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

// TestDown_AlreadyStoppedIsNotAnError avoids a redundant cloud call and a
// misleading "stopped" message.
func TestDown_AlreadyStoppedIsNotAnError(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDown})

	if err := env.run("down", "mybox"); err != nil {
		t.Fatalf("down on an already-stopped box: %v", err)
	}

	if !strings.Contains(env.errOut.String(), "already stopped") {
		t.Errorf("stderr = %q, want it to say the box is already stopped", env.errOut)
	}

	if env.provider.statusCalls != 1 || env.provider.downCalls != 0 {
		t.Errorf("status=%d down=%d, want the live status checked and no stop issued",
			env.provider.statusCalls, env.provider.downCalls)
	}
}

// TestDown_StopsABoxStartedElsewhere covers a stale cache: a box recorded as
// stopped but started from the console was reported "already stopped" and
// left running and billing.
func TestDown_StopsABoxStartedElsewhere(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDown})
	env.provider.liveStatus = state.StatusUp

	if err := env.run("down", "mybox"); err != nil {
		t.Fatalf("down: %v", err)
	}

	if env.provider.downCalls != 1 {
		t.Error("a running box recorded as stopped was not stopped")
	}
}

// TestRm_RefusesWithoutConfirmation is the guard on an irreversible action.
// With a non-terminal stdin it must fail rather than block on a prompt that
// nothing can answer.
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

func TestConfirm_YesFlagSkipsPrompt(t *testing.T) {
	t.Parallel()

	cmd := &cobra.Command{}
	addConfirmFlag(cmd)
	cmd.SetIn(strings.NewReader(""))
	cmd.SetErr(io.Discard)

	if err := cmd.Flags().Set("yes", "true"); err != nil {
		t.Fatalf("setting flag: %v", err)
	}

	ok, err := confirm(cmd, "Delete everything?")
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}

	if !ok {
		t.Error("confirm with --yes = false, want true")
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
		{value: "0s", wantSec: 0},
		// "0m" previously fell through as a zero timeout and then failed
		// immediately with "SSH not ready after 0s".
		{value: "0m", wantSec: 0},
		{value: "0h", wantSec: 0},
		{value: "30s", wantSec: 30},
		{value: "5m", wantSec: 300},
		{value: "bogus", wantErr: true},
		{value: "-5m", wantErr: true},
		{value: "5", wantErr: true},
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

// TestWaitFlag_AcceptsSpaceSeparatedValue is the regression test for the form
// the README documents. A NoOptDefVal on the flag consumed the default as soon
// as pflag saw a bare --wait, leaving "10m" to be parsed as a positional
// argument and failing with "accepts 1 arg(s), received 2".
func TestWaitFlag_AcceptsSpaceSeparatedValue(t *testing.T) {
	t.Parallel()

	cmd := &cobra.Command{Use: "probe", Args: cobra.ExactArgs(1), RunE: func(*cobra.Command, []string) error {
		return nil
	}}
	addWaitFlag(cmd, "")
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"mybox", "--wait", "10m"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("--wait 10m was rejected: %v", err)
	}

	got, err := waitTimeout(cmd)
	if err != nil {
		t.Fatalf("waitTimeout: %v", err)
	}

	if got.Minutes() != 10 {
		t.Errorf("--wait 10m produced %v, want 10m", got)
	}
}

func TestParsePathPairs(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	pairs, err := parsePathPairs([]string{dir + ":/home/dev/project"})
	if err != nil {
		t.Fatalf("parsePathPairs: %v", err)
	}

	if len(pairs) != 1 {
		t.Fatalf("got %d pairs, want 1", len(pairs))
	}

	if pairs[0].local != dir || pairs[0].remote != "/home/dev/project" {
		t.Errorf("got %+v, want local=%q remote=/home/dev/project", pairs[0], dir)
	}
}

// TestParsePathPairs_ValidatesEverythingUpFront is the fix for partial
// application: validation used to happen inside the session-creation loop, so
// a typo in the last argument was only found after earlier sessions were
// already running.
func TestParsePathPairs_ValidatesEverythingUpFront(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	tests := []struct {
		name string
		args []string
	}{
		{name: "missing local path", args: []string{dir + ":/ok", "/no/such/dir:/home/dev/x"}},
		{name: "relative remote path", args: []string{dir + ":relative"}},
		{name: "no colon", args: []string{"just-a-path"}},
		{name: "empty remote", args: []string{dir + ":"}},
		{name: "empty local", args: []string{":/home/dev/x"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := parsePathPairs(tt.args); err == nil {
				t.Errorf("parsePathPairs(%v) = nil error, want a rejection", tt.args)
			}
		})
	}
}

// TestParsePathPairs_RejectsFileAsLocalPath keeps mutagen from being handed a
// source it cannot sync.
func TestParsePathPairs_RejectsFileAsLocalPath(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("writing file: %v", err)
	}

	if _, err := parsePathPairs([]string{file + ":/home/dev/x"}); err == nil {
		t.Error("parsePathPairs accepted a file as the local path, want a rejection")
	}
}

func TestDash(t *testing.T) {
	t.Parallel()

	if got := dash(""); got != "-" {
		t.Errorf("dash(\"\") = %q, want -", got)
	}

	if got := dash("value"); got != "value" {
		t.Errorf("dash(%q) = %q, want it unchanged", "value", got)
	}
}

func TestPort(t *testing.T) {
	t.Parallel()

	// 0 would render as a misleading port number.
	if got := port(0); got != "-" {
		t.Errorf("port(0) = %q, want -", got)
	}

	if got := port(2222); got != "2222" {
		t.Errorf("port(2222) = %q, want 2222", got)
	}
}

// TestDown_CallsProviderAndPersistsState exercises the full command path.
func TestDown_CallsProviderAndPersistsState(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp, IP: "192.0.2.1"})

	if err := env.run("down", "mybox"); err != nil {
		t.Fatalf("down: %v", err)
	}

	if env.provider.downCalls != 1 {
		t.Errorf("provider.Down called %d times, want 1", env.provider.downCalls)
	}

	got, err := state.Load(state.Path(filepath.Join(env.dataDir, "mybox")))
	if err != nil {
		t.Fatalf("loading state: %v", err)
	}

	if got.Status != state.StatusDown {
		t.Errorf("persisted status = %q, want %q", got.Status, state.StatusDown)
	}
}

// TestRm_DeletesRemoteAndLocal covers the whole irreversible path.
func TestRm_DeletesRemoteAndLocal(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDown})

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

// TestRm_KeepLocalRetainsState covers the deliberate exception, which must
// still delete the cloud resources.
func TestRm_KeepLocalRetainsState(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDown})

	if err := env.run("rm", "mybox", "--yes", "--keep-local"); err != nil {
		t.Fatalf("rm --keep-local: %v", err)
	}

	if env.provider.deleteCalls != 1 {
		t.Errorf("provider.Delete called %d times, want 1", env.provider.deleteCalls)
	}

	if _, err := os.Stat(filepath.Join(env.dataDir, "mybox")); err != nil {
		t.Errorf("--keep-local removed the local directory: %v", err)
	}

	// "down" claimed a box with no cloud resources was merely stopped.
	if st, err := state.Load(state.Path(filepath.Join(env.dataDir, "mybox"))); err != nil || st.Status != state.StatusDeleted {
		t.Errorf("state = (%+v, %v), want the box marked deleted", st, err)
	}
}

// TestRm_OfADeletedBoxSkipsTheCloud covers 'rm' after 'rm --keep-local':
// there is nothing left in the cloud, and asking the provider to delete it
// again failed for want of recorded IDs.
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

// TestRm_ProviderFailureLeavesStateIntact ensures a failed cloud delete does
// not destroy the local record needed to retry.
func TestRm_ProviderFailureLeavesStateIntact(t *testing.T) {
	env := newTestEnv(t)
	env.provider.err = errFakeProvider
	env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusDown})

	if err := env.run("rm", "mybox", "--yes"); err == nil {
		t.Fatal("rm returned nil despite the provider failing")
	}

	if _, err := os.Stat(filepath.Join(env.dataDir, "mybox")); err != nil {
		t.Error("rm removed local state even though the cloud delete failed")
	}
}

// TestLs_RefreshQueriesProvider covers Provider.Status, which was implemented
// by both providers and called from nowhere, leaving ls permanently stale.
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

// TestUp_ConcurrentRunsAreRejected is the guard against two 'up' runs each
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

// TestBoxNameCompletion offers existing names, which no command did before.
func TestBoxNameCompletion(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "alpha", Provider: "hetzner", Status: state.StatusUp})
	env.writeBox(t, &state.Box{Name: "beta", Provider: "hetzner", Status: state.StatusDown})

	if err := env.runComplete("ssh", ""); err != nil {
		t.Fatalf("completion: %v", err)
	}

	out := env.out.String()

	for _, want := range []string{"alpha", "beta"} {
		if !strings.Contains(out, want) {
			t.Errorf("completion output missing %q:\n%s", want, out)
		}
	}
}

func TestBoxNameCompletion_FiltersByPrefix(t *testing.T) {
	env := newTestEnv(t)
	env.writeBox(t, &state.Box{Name: "alpha", Provider: "hetzner", Status: state.StatusUp})
	env.writeBox(t, &state.Box{Name: "beta", Provider: "hetzner", Status: state.StatusUp})

	if err := env.runComplete("ssh", "al"); err != nil {
		t.Fatalf("completion: %v", err)
	}

	out := env.out.String()

	if !strings.Contains(out, "alpha") {
		t.Errorf("completion did not offer the matching name:\n%s", out)
	}

	if strings.Contains(out, "beta") {
		t.Errorf("completion offered a non-matching name:\n%s", out)
	}
}

// TestUp_PersistsResourceIDsWhenProviderFails is the regression test for a
// billed orphan. Providers write each resource identifier into Request.Box as
// soon as that resource exists, so a failure partway through creation -- or a
// cancelled context -- must still leave those identifiers on disk. Otherwise
// the VM is running, billing, and codebox has no record of it.
func TestUp_PersistsResourceIDsWhenProviderFails(t *testing.T) {
	env := newTestEnv(t)
	env.provider.err = errFakeProvider
	env.provider.idsBeforeFailure = map[string]string{
		"server_id":   "12345",
		"firewall_id": "678",
	}

	if err := env.run("up", "mybox", "--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24"); err == nil {
		t.Fatal("up returned nil despite the provider failing")
	}

	st, err := state.Load(state.Path(filepath.Join(env.dataDir, "mybox")))
	if err != nil {
		t.Fatalf("state was not written at all after a failed up: %v", err)
	}

	if got := st.ProviderData["server_id"]; got != "12345" {
		t.Errorf("server_id = %q, want 12345; the VM is running with no local record of it", got)
	}

	if got := st.ProviderData["firewall_id"]; got != "678" {
		t.Errorf("firewall_id = %q, want 678", got)
	}

	// The box must remain flagged as mid-provision so it is visibly not ready.
	if st.Status != state.StatusProvisioning {
		t.Errorf("status = %q, want %q", st.Status, state.StatusProvisioning)
	}
}

// TestUp_PersistsResourceIDsOnCancellation covers the interrupt path, which is
// the most likely way to hit this in practice.
func TestUp_PersistsResourceIDsOnCancellation(t *testing.T) {
	env := newTestEnv(t)
	env.provider.err = context.Canceled
	env.provider.idsBeforeFailure = map[string]string{"server_id": "99"}

	if err := env.run("up", "mybox", "--no-tailscale", "--ssh-allow-cidr", "203.0.113.0/24"); err == nil {
		t.Fatal("up returned nil despite cancellation")
	}

	st, err := state.Load(state.Path(filepath.Join(env.dataDir, "mybox")))
	if err != nil {
		t.Fatalf("state was not written after cancellation: %v", err)
	}

	if got := st.ProviderData["server_id"]; got != "99" {
		t.Errorf("server_id = %q, want 99; an interrupted up orphaned the VM", got)
	}
}

// TestLs_RefreshSkipsABusyBox ensures a refresh never saves over a box that
// another command is changing; it used to take no lock at all.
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
