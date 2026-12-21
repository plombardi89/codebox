package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/lock"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// testAuthKey stands in for a Tailscale auth key.
const testAuthKey = "tskey-auth-ktest123-abcdef"

// TestLs_EmptyListingAndJSON keeps piped output clean: the guidance for an
// empty listing goes to stderr, and JSON is always an array.
func TestLs_EmptyListingAndJSON(t *testing.T) {
	env := newTestEnv(t)

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	if !strings.Contains(env.errOut.String(), "No boxes found") || env.out.Len() != 0 {
		t.Errorf("stdout = %q, stderr = %q; want guidance about creating a box on stderr only", env.out, env.errOut)
	}

	if err := env.run("ls", "--json"); err != nil {
		t.Fatalf("ls --json: %v", err)
	}

	if got := strings.TrimSpace(env.out.String()); got != "[]" {
		t.Errorf("empty JSON listing = %q, want []", got)
	}

	env.provider.addBox("mybox", provider.StatusUp)
	env.tailnet.add(boxPeer("mybox", "n1"))

	if err := env.run("ls", "--json"); err != nil {
		t.Fatalf("ls --json: %v", err)
	}

	var boxes []listedBox
	if err := json.Unmarshal(env.out.Bytes(), &boxes); err != nil || len(boxes) != 1 ||
		boxes[0] != (listedBox{
			Name: "mybox", Provider: "hetzner", Status: "up", Tailnet: "online",
			Host: "codebox-mybox.tail.ts.net",
		}) {
		t.Errorf("JSON = %s (%v), want mybox, up, online", env.out, err)
	}
}

func TestLs_JSONKeepsDiagnosticsOnStderr(t *testing.T) {
	env := newTestEnv(t)
	env.provider.findErr = errFakeProvider

	if err := env.run("ls"); err != nil || strings.Contains(env.errOut.String(), "No boxes found") ||
		!strings.Contains(env.errOut.String(), errFakeProvider.Error()) {
		t.Errorf("incomplete search: %v, stderr %q", err, env.errOut)
	}

	for _, verbose := range []bool{false, true} {
		args := []string{"ls", "--json"}
		if verbose {
			args = append(args, "--verbose")
		}

		if err := env.run(args...); err != nil {
			t.Fatal(err)
		}

		if got := env.out.String(); got != "[]\n" {
			t.Errorf("%v: stdout = %q, want just JSON", args, got)
		}

		warning := env.errOut.String()
		if !strings.Contains(warning, errFakeProvider.Error()) || strings.ContainsAny(warning, "\r\x1b") ||
			strings.Contains(warning, "level=WARN") != verbose || strings.HasPrefix(warning, "Warning:") == verbose {
			t.Errorf("%v: unexpected diagnostic %q", args, warning)
		}
	}
}

func TestLs_RendersTable(t *testing.T) {
	env := newTestEnv(t)

	env.provider.addBox("mybox", provider.StatusUp)
	env.provider.boxes["mybox"].Profile = "python"

	env.tailnet.add(boxPeer("mybox", "n1"))

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	out := env.out.String()

	for _, want := range []string{
		"NAME", "STATUS", "HOST", "mybox", "hetzner", "up", "python", "online",
		"codebox-mybox.tail.ts.net",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}
}

func TestLs_EscapesControlsInTableCells(t *testing.T) {
	var out strings.Builder

	boxes := []listedBox{{Name: "mybox", Profile: "two words\t\n\r\x1b[2J", Host: "example"}}
	if err := writeBoxTable(&out, boxes); err != nil {
		t.Fatal(err)
	}

	if got := out.String(); strings.Count(got, "\n") != 2 || !strings.Contains(got, `two words\t\n\x0d\x1b[2J`) {
		t.Errorf("unexpected table: %q", got)
	}
}

// TestLs_EmptyFieldsRenderAsDash keeps columns unambiguous.
func TestLs_EmptyFieldsRenderAsDash(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("bare", provider.StatusDown)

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

// lsRow returns the line of ls's table for the box name, or "".
func lsRow(env *testEnv, name string) string {
	for _, l := range strings.Split(env.out.String(), "\n") {
		if strings.HasPrefix(l, name+" ") {
			return strings.Join(strings.Fields(l), " ")
		}
	}

	return ""
}

// TestLs_JoinsTheTailnet: a box is listed as its provider has it, with
// whether its machine is on the tailnet; a box the tailnet has that no
// provider here does is "elsewhere" once every provider was asked, and only
// "on the tailnet" while one could not be, which may have it.
func TestLs_JoinsTheTailnet(t *testing.T) {
	env := newTestEnv(t)

	env.provider.addBox("mine", provider.StatusDown)
	env.provider.addBox("nowhere", provider.StatusUp)

	offline := boxPeer("mine", "n1")
	offline.Online = false
	untagged := boxPeer("theirs", "n3")
	untagged.Tags = nil

	env.tailnet.add(offline, boxPeer("other", "n2"), untagged)

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	for name, want := range map[string]string{
		"mine":    "mine down hetzner - offline -",
		"nowhere": "nowhere up hetzner - - -",
		"other":   "other elsewhere - - online codebox-other.tail.ts.net",
		"theirs":  "",
	} {
		if got := lsRow(env, name); got != want {
			t.Errorf("ls row of %s = %q, want %q", name, got, want)
		}
	}

	env.provider.findErr = errFakeProvider

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	if got := lsRow(env, "other"); !strings.HasPrefix(got, "other on the tailnet") {
		t.Errorf("ls row of other = %q, want it on the tailnet, not elsewhere", got)
	}

	if !strings.Contains(env.errOut.String(), errFakeProvider.Error()) {
		t.Errorf("stderr = %q, want the provider that could not be asked reported", env.errOut)
	}
}

// TestLs_DoesNotGuessWhoseMachineItIs: a name two providers each have a box
// of has machines on the tailnet that could be either's; both are listed
// with them, and neither with a host.
func TestLs_DoesNotGuessWhoseMachineItIs(t *testing.T) {
	hetzner, podman := newFakeProvider("hetzner"), newFakeProvider("podman")
	env := newTestEnvWith(t, hetzner, podman)

	hetzner.addBox("mybox", provider.StatusUp)
	podman.addBox("mybox", provider.StatusUp)
	env.tailnet.add(boxPeer("mybox", "n1"))

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	var rows []string

	for _, l := range strings.Split(env.out.String(), "\n") {
		if strings.HasPrefix(l, "mybox ") {
			rows = append(rows, strings.Join(strings.Fields(l), " "))
		}
	}

	if want := []string{"mybox up hetzner - online -", "mybox up podman - online -"}; !slices.Equal(rows, want) {
		t.Errorf("ls rows = %q, want %q", rows, want)
	}
}

// TestLs_PassesOverProvidersNotConfigured: a provider with no credentials
// here has no boxes to list, which is no failure, and says nothing.
func TestLs_PassesOverProvidersNotConfigured(t *testing.T) {
	env := newTestEnv(t)
	env.provider.notConfigured = true
	env.tailnet.add(boxPeer("other", "n2"))

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	if env.errOut.Len() != 0 || !strings.HasPrefix(lsRow(env, "other"), "other elsewhere") {
		t.Errorf("stdout = %q, stderr = %q; want other elsewhere, and no warning", env.out, env.errOut)
	}
}

// TestLs_ListsWithoutTheTailnet: a tailnet that cannot be read hides no box
// its providers have; it is said that hosts are not shown.
func TestLs_ListsWithoutTheTailnet(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusUp)
	env.tailnet.fail(tailnet.ErrNotRunning)

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	if !strings.HasPrefix(lsRow(env, "mybox"), "mybox up") || !strings.Contains(env.errOut.String(), "tailnet") {
		t.Errorf("stdout = %q, stderr = %q; want mybox listed, and the tailnet reported", env.out, env.errOut)
	}
}

// TestLs_ReportsAnEarlierCodebosDirectories: an earlier codebox kept each
// box's state in a directory of its own, which this one neither reads nor
// removes, but reports, so that the box it records is deleted with that
// release.
func TestLs_ReportsAnEarlierCodebosDirectories(t *testing.T) {
	env := newTestEnv(t)

	old := filepath.Join(env.dataDir, "oldbox")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(old, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(env.dataDir, "profiles"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := env.run("ls"); err != nil {
		t.Fatalf("ls: %v", err)
	}

	if !strings.Contains(env.errOut.String(), old) || strings.Contains(env.errOut.String(), "profiles") {
		t.Errorf("stderr = %q, want %s reported, and nothing else", env.errOut, old)
	}
}

// TestDataDirectoriesSeeTheSameBoxes: a box has no record but its
// provider's and the tailnet's, so a second data directory, as on another
// machine, sees the box another created, and reaches it.
func TestDataDirectoriesSeeTheSameBoxes(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	env.joinsOnCreate(t, "n1")

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	first := env.dataDir
	env.dataDir = shortTempDir(t)

	if err := env.run("ls"); err != nil || !strings.HasPrefix(lsRow(env, "mybox"), "mybox up hetzner") {
		t.Errorf("ls from another data directory = %v:\n%s", err, env.out)
	}

	if err := env.run("ssh", "mybox", "--manual"); err != nil {
		t.Fatalf("ssh --manual from another data directory: %v", err)
	}

	for _, dir := range []string{first, env.dataDir} {
		if _, err := os.Stat(filepath.Join(dir, "mybox")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s has a directory of the box's (stat error %v)", dir, err)
		}
	}
}

// TestMissingBoxErrorIsActionable: a mistyped name is reported as a missing
// box, saying where it was looked for, with a pointer to 'codebox ls'.
func TestMissingBoxErrorIsActionable(t *testing.T) {
	env := newTestEnv(t)

	for _, args := range [][]string{{"down", "mybx"}, {"rm", "mybx", "--yes"}} {
		err := env.run(args...)
		if !errors.Is(err, errNoSuchBox) || !strings.Contains(err.Error(), "codebox ls") ||
			!strings.Contains(err.Error(), "Searched: Hetzner") {
			t.Errorf("%v: error = %v, want errNoSuchBox, naming hetzner, and suggesting 'codebox ls'", args, err)
		}
	}
}

// TestSSH_ABoxNotOnTheTailnetSaysWhatToDo: a box is reached over the tailnet
// alone; one not on it -- stopped, say -- is reported so, with how to start
// it.
func TestSSH_ABoxNotOnTheTailnetSaysWhatToDo(t *testing.T) {
	env := newTestEnv(t)
	stubExecSSH(t, func([]string) { t.Fatal("ssh ran for a stopped box") })
	env.provider.addBox("stopped", provider.StatusDown)

	err := env.run("ssh", "stopped")
	if !errors.Is(err, tailnet.ErrPeerNotOnline) || !strings.Contains(err.Error(), "codebox up stopped") {
		t.Errorf("error = %v, want ErrPeerNotOnline, suggesting 'codebox up stopped'", err)
	}
}

// TestDown always asks the provider to stop the box, whatever its status: a
// box started from the cloud console or another machine must still be
// stopped, and on Azure a VM that is stopped but still allocated -- and
// billed -- reads as "down" until it is deallocated.
func TestDown(t *testing.T) {
	for _, status := range []string{provider.StatusUp, provider.StatusDown} {
		t.Run(status, func(t *testing.T) {
			env := newTestEnv(t)
			found := env.provider.addBox("mybox", status)

			if err := env.run("down", "mybox"); err != nil {
				t.Fatalf("down: %v", err)
			}

			if n := len(env.provider.downRequests); n != 1 || env.provider.downRequests[0].Box.VMID != found.VMID {
				t.Errorf("provider.Down called %d times, want once, on the box as found", n)
			}

			if got := env.provider.box("mybox").Status; got != provider.StatusDown {
				t.Errorf("status = %q, want %q", got, provider.StatusDown)
			}

			if env.out.String() != "mybox stopped.\n" || !strings.HasPrefix(env.errOut.String(), "Stopping mybox") {
				t.Errorf("unexpected stop output: stdout %q, stderr %q", env.out, env.errOut)
			}
		})
	}
}

// TestDown_ReportsAProviderFailure covers a box whose provider fails to stop
// it: that is a failure, not "already stopped".
func TestDown_ReportsAProviderFailure(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusDown)
	env.provider.err = errFakeProvider

	if err := env.run("down", "mybox"); !errors.Is(err, errFakeProvider) {
		t.Errorf("error = %v, want the provider's failure", err)
	}

	if strings.Contains(env.out.String(), "stopped") {
		t.Errorf("stdout = %q, claims the box is stopped although the provider failed", env.out)
	}
}

// TestRm_RefusesWithoutConfirmation guards an irreversible action. With a
// non-terminal stdin it fails rather than block on a prompt that nothing can
// answer, and the prompt lists what would be deleted, with what the provider
// says it deletes besides.
func TestRm_RefusesWithoutConfirmation(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusDown)
	env.provider.deleteWarning = "is deleted with everything in it."

	err := env.run("rm", "mybox")
	if err == nil {
		t.Fatal("rm without --yes on a non-terminal returned nil, want a refusal")
	}

	if !strings.Contains(err.Error(), "--yes") || !strings.Contains(err.Error(), "vm vm-1") ||
		!strings.Contains(err.Error(), "resources? mybox is deleted with everything in it. This cannot be undone.") {
		t.Errorf("error = %q, want it to mention --yes, the box's resources, and the provider's warning", err)
	}

	if env.provider.box("mybox") == nil || len(env.provider.deleteRequests) != 0 {
		t.Error("rm deleted the box despite refusing to confirm")
	}

	if strings.Contains(env.errOut.String(), "Deleting") || env.out.Len() != 0 {
		t.Error("rm reported deletion before confirmation")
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

// TestRm_DeletesTheBox covers the whole irreversible path: the box's
// resources go, and so do its entry in ssh_config and its machine's keys in
// known_hosts; the machine itself stays on the tailnet, and the user is told
// to remove it.
func TestRm_DeletesTheBox(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusUp)
	env.provider.addBox("other", provider.StatusUp)

	for _, name := range []string{"mybox", "other"} {
		if err := sshconfig.WriteBox(env.dataDir, name, "codebox-"+name+".tail.ts.net", "n-"+name,
			[]ssh.PublicKey{testHostKey.PublicKey()}); err != nil {
			t.Fatal(err)
		}
	}

	env.tailnet.add(boxPeer("mybox", "n1"))

	if err := env.run("rm", "mybox", "--yes"); err != nil {
		t.Fatalf("rm: %v", err)
	}

	if len(env.provider.deleteRequests) != 1 || env.provider.box("mybox") != nil {
		t.Errorf("provider.Delete called %d times, want once, deleting the box", len(env.provider.deleteRequests))
	}

	if env.out.String() != "mybox deleted.\n" || !strings.HasPrefix(env.errOut.String(), "Deleting mybox") {
		t.Errorf("unexpected deletion output: stdout %q, stderr %q", env.out, env.errOut)
	}

	for _, path := range []string{sshconfig.ConfigPath(env.dataDir), sshconfig.KnownHostsPath(env.dataDir)} {
		content, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(content), "codebox-mybox") || !strings.Contains(string(content), "codebox-other") {
			t.Errorf("%s = %q (%v), want mybox's lines gone, and other's kept", path, content, err)
		}
	}

	if !strings.Contains(env.errOut.String(), "admin console") || !strings.Contains(env.errOut.String(), "--new") {
		t.Errorf("stderr = %q, want the machine left on the tailnet reported, with what to do", env.errOut)
	}
}

func TestRm_BackgroundAndWait(t *testing.T) {
	env := newTestEnv(t)
	env.provider.asyncDelete = true
	env.provider.addBox("mybox", provider.StatusUp)

	if err := env.run("rm", "mybox", "--yes"); err != nil {
		t.Fatal(err)
	}

	if got := env.out.String(); !strings.Contains(got, "Deletion requested for mybox") || strings.Contains(got, "deleted") {
		t.Fatalf("expected acknowledgment only: %q", got)
	}

	if err := env.run("ls", "--json"); err != nil || !strings.Contains(env.out.String(), `"status": "deleting"`) {
		t.Fatalf("listing pending deletion: %v, %q", err, env.out)
	}

	for _, args := range [][]string{{"up", "mybox"}, {"up", "mybox", "--recreate", "--yes", "--new"}} {
		if err := env.run(args...); err == nil || !strings.Contains(err.Error(), "being deleted") {
			t.Errorf("%v: expected deletion refusal, got %v", args, err)
		}
	}

	if len(env.provider.upRequests)+len(env.provider.destroyRequests)+len(env.provider.rebuildRequests) != 0 {
		t.Fatal("attempted to reuse a box undergoing deletion")
	}

	if err := env.run("rm", "mybox", "--wait", "--yes"); err != nil || env.out.String() != "mybox deleted.\n" || env.provider.box("mybox") != nil {
		t.Errorf("waiting for deletion: %v, %q", err, env.out)
	}
}

// TestDescribeResources: what rm asks to delete is listed by kind, with IDs
// too long to read cut to their first twelve digits.
func TestDescribeResources(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 4)

	got := describeResources(&provider.Box{Resources: map[string]string{
		"images": id + " " + id, "network": "codebox-mybox", "server_id": "123",
	}})
	if want := "images 0123456789ab 0123456789ab, network codebox-mybox, server_id 123"; got != want {
		t.Errorf("describeResources = %q, want %q", got, want)
	}

	if got := describeResources(&provider.Box{}); got != "none listed" {
		t.Errorf("describeResources of no resources = %q", got)
	}
}

// TestRm_ReportsAFailedDelete: a box not wholly deleted is said to be, and
// 'rm' again is how what is left of it goes.
func TestRm_ReportsAFailedDelete(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusUp)
	env.provider.err = errFakeProvider

	err := env.run("rm", "mybox", "--yes")
	if !errors.Is(err, errFakeProvider) || !strings.Contains(err.Error(), "retry 'codebox rm mybox --wait'") {
		t.Errorf("rm = %v, want the failure, and to run the command again", err)
	}

	if env.out.Len() != 0 {
		t.Errorf("stdout = %q, claims the box was deleted", env.out)
	}
}

// TestUp_ConcurrentRunsAreRejected guards against two 'up' runs on this
// machine each creating a box. The lock is the user's, whichever data
// directory a command uses, and fails fast rather than queueing.
func TestUp_ConcurrentRunsAreRejected(t *testing.T) {
	env := newTestEnv(t)

	unlock, err := lock.Box("mybox")
	if err != nil {
		t.Fatalf("taking the lock: %v", err)
	}

	defer func() {
		if err := unlock(); err != nil {
			t.Errorf("unlock: %v", err)
		}
	}()

	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	for _, args := range [][]string{{"up", "mybox"}, {"down", "mybox"}, {"rm", "mybox", "--yes"}} {
		if err := env.run(args...); !errors.Is(err, lock.ErrLocked) {
			t.Errorf("%v while another process held the box lock = %v, want ErrLocked", args, err)
		}
	}

	if calls := env.provider.findCalls; len(calls) != 0 {
		t.Errorf("the provider was asked of the box %d times despite the lock", len(calls))
	}
}

// TestBoxNameCompletion offers the boxes on the tailnet whose names match
// what is typed, and suggests nothing when the tailnet cannot be read.
func TestBoxNameCompletion(t *testing.T) {
	env := newTestEnv(t)

	offline := boxPeer("beta", "n2")
	offline.Online = false
	env.tailnet.add(boxPeer("alpha", "n1"), offline)

	for typed, want := range map[string][]string{"": {"alpha\tonline", "beta\toffline"}, "al": {"alpha\tonline"}} {
		if err := env.runComplete("ssh", typed); err != nil {
			t.Fatalf("completion: %v", err)
		}

		for _, name := range []string{"alpha\tonline", "beta\toffline"} {
			if offered := strings.Contains(env.out.String(), name); offered != slices.Contains(want, name) {
				t.Errorf("completing %q: %q offered = %v:\n%s", typed, name, offered, env.out)
			}
		}
	}

	env.tailnet.fail(tailnet.ErrNotRunning)

	if err := env.runComplete("ssh", ""); err != nil || strings.Contains(env.out.String(), "alpha") {
		t.Errorf("completion with the tailnet unreadable = %v:\n%s", err, env.out)
	}
}

// TestCommands_ExplainARefusal: a provider refuses to act on a resource that
// is no longer the box's when it comes to. Every command that acts on a box
// reports it the same way, with what can be done about it.
func TestCommands_ExplainARefusal(t *testing.T) {
	for _, args := range [][]string{
		{"up", "mybox", "--wait", "0"},
		{"down", "mybox"},
		{"rm", "mybox", "--yes"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.addBox("mybox", provider.StatusUp)
			env.provider.err = fmt.Errorf("server 1: %w", provider.ErrNotOwned)

			err := env.run(args...)
			if !errors.Is(err, provider.ErrNotOwned) || !strings.Contains(err.Error(), "codebox ls") {
				t.Fatalf("%v: error = %v, want the provider's refusal, explained", args, err)
			}

			if strings.Contains(err.Error(), "retry 'codebox rm") {
				t.Fatalf("%v: suggested deleting a resource of uncertain ownership", args)
			}
		})
	}
}

// TestFindBox covers how a box is found among providers: in the one that
// has it; in none, saying which were searched; refused if two have it, or
// one does while another could not be searched -- unless --provider names
// the one that does; and refused if it is an earlier codebox's, or two
// resources of a kind claim it.
func TestFindBox(t *testing.T) {
	setUp := func(t *testing.T) (*testEnv, *fakeProvider, *fakeProvider) {
		t.Helper()

		hetzner, podman := newFakeProvider("hetzner"), newFakeProvider("podman")
		env := newTestEnvWith(t, hetzner, podman)
		env.provider = hetzner

		return env, hetzner, podman
	}

	t.Run("found in one", func(t *testing.T) {
		env, _, podman := setUp(t)
		podman.addBox("mybox", provider.StatusUp)

		if err := env.run("down", "mybox"); err != nil || len(podman.downRequests) != 1 {
			t.Errorf("down = %v, with %d podman calls; want podman's box stopped", err, len(podman.downRequests))
		}

		if err := env.run("down", "mybox", "--provider", "hetzner"); err == nil ||
			!strings.Contains(err.Error(), "on Podman, not Hetzner") || !strings.Contains(err.Error(), "--provider podman") {
			t.Errorf("down --provider hetzner = %v, want the box's provider named", err)
		}
	})

	t.Run("found in two", func(t *testing.T) {
		env, hetzner, podman := setUp(t)
		hetzner.addBox("mybox", provider.StatusUp)
		podman.addBox("mybox", provider.StatusUp)

		if err := env.run("down", "mybox"); err == nil || !strings.Contains(err.Error(), "Found on: Hetzner, Podman") {
			t.Errorf("down = %v, want both providers named", err)
		}
	})

	t.Run("found in one while another failed", func(t *testing.T) {
		env, hetzner, podman := setUp(t)
		hetzner.findErr = errFakeProvider

		podman.addBox("mybox", provider.StatusUp)

		if err := env.run("down", "mybox"); !errors.Is(err, errNotSearched) || !strings.Contains(err.Error(), "--provider podman") {
			t.Errorf("down = %v, want it refused, suggesting --provider podman", err)
		}

		if err := env.run("down", "mybox", "--provider", "podman"); err != nil || len(podman.downRequests) != 1 {
			t.Errorf("down --provider podman = %v, want podman's box stopped", err)
		}
	})

	t.Run("not found while another failed", func(t *testing.T) {
		env, hetzner, _ := setUp(t)
		hetzner.findErr = errFakeProvider

		err := env.run("down", "mybox")
		if !errors.Is(err, errNoSuchBox) || !errors.Is(err, errNotSearched) || !errors.Is(err, errFakeProvider) ||
			!strings.Contains(err.Error(), "Searched: Podman") || !strings.Contains(err.Error(), "Hetzner: "+errFakeProvider.Error()) ||
			strings.Contains(err.Error(), "not found") {
			t.Errorf("down = %v, want no box, naming podman searched, and hetzner not", err)
		}
	})

	t.Run("not configured", func(t *testing.T) {
		env, hetzner, podman := setUp(t)
		hetzner.notConfigured = true

		podman.addBox("mybox", provider.StatusUp)

		if err := env.run("down", "mybox"); err != nil {
			t.Errorf("down = %v; a provider not configured here is not searched, and no failure", err)
		}
	})

	for status, want := range map[string]error{
		provider.StatusLegacy: provider.ErrLegacy, provider.StatusConflict: provider.ErrConflict,
	} {
		t.Run(status, func(t *testing.T) {
			env, hetzner, _ := setUp(t)
			hetzner.addBox("mybox", status)

			for _, args := range [][]string{{"up", "mybox"}, {"down", "mybox"}, {"rm", "mybox", "--yes"}} {
				if err := env.run(args...); !errors.Is(err, want) {
					t.Errorf("%v = %v, want %v", args, err, want)
				}
			}

			if hetzner.calls() != "up=0 down=0 delete=0 destroy=0" {
				t.Errorf("provider calls: %s, want none", hetzner.calls())
			}
		})
	}
}
