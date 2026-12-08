package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/statesync"
)

// gitOnly puts git, and nothing else, on PATH, and returns where it is; the
// test is skipped without it.
func gitOnly(t *testing.T, git string) {
	t.Helper()

	bin := t.TempDir()
	if err := os.Symlink(git, filepath.Join(bin, "git")); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", bin)
}

// TestState_TwoMachines: one machine publishes its box, another joins, both
// change it differently, and it is blocked on both until one version is
// chosen -- which then holds on both.
func TestState_TwoMachines(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}

	remote := filepath.Join(t.TempDir(), "state.git")
	if out, err := exec.CommandContext(t.Context(), git, "init", "-q", "--bare", "-b", "main", remote).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}

	desk, laptop := newTestEnv(t), newTestEnv(t)
	gitOnly(t, git)

	writeExistingBox(t, desk, tailnetBox(state.StatusUp))

	if err := desk.run("state", "init", remote); err != nil || !strings.Contains(desk.out.String(), "Published") {
		t.Fatalf("desk: state init = %v, %q; want the box published", err, desk.out)
	}

	if err := laptop.run("state", "init", remote); err != nil || !strings.Contains(laptop.out.String(), "1 box (mybox)") {
		t.Fatalf("laptop: state init = %v, %q; want mybox joined", err, laptop.out)
	}

	if _, err := os.Stat(sshkey.PrivateKeyPath(datadir.SSHDir(laptop.dataDir, "mybox"))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the private key reached the joining machine (%v)", err)
	}

	// Each changes the box its own way, and syncs.
	st := loadState(t, desk, "mybox")
	st.Status = state.StatusDown
	desk.writeBox(t, st)

	if err := desk.run("ls"); err != nil {
		t.Fatal(err)
	}

	st = loadState(t, laptop, "mybox")
	st.VMID = "vm-laptop"
	laptop.writeBox(t, st)

	if err := laptop.run("ls"); err != nil {
		t.Fatal(err)
	}

	if err := laptop.run("state", "status"); err != nil || !strings.Contains(laptop.out.String(), "box mybox is blocked") ||
		!strings.Contains(laptop.out.String(), `VM "vm-laptop"`) {
		t.Errorf("state status = %v, %q; want mybox blocked, laptop's version listed", err, laptop.out)
	}

	if err := laptop.run("down", "mybox"); !errors.Is(err, errBlocked) {
		t.Errorf("down = %v, want it refused as blocked", err)
	}

	conflicts, err := statesync.Conflicts(laptop.dataDir)
	if err != nil || len(conflicts) != 1 || len(conflicts[0].Candidates) != 1 {
		t.Fatalf("conflicts = %+v, %v; want laptop's version of mybox set aside", conflicts, err)
	}

	id := conflicts[0].Candidates[0].ID

	if err := laptop.run("state", "resolve", "mybox", id, "--yes"); err != nil {
		t.Fatalf("state resolve: %v", err)
	}

	if got := laptop.errOut.String(); !strings.Contains(got, "Keeping "+id) || !strings.Contains(got, "Discarding") {
		t.Errorf("state resolve said %q, want what is kept and discarded", got)
	}

	if err := desk.run("ls"); err != nil {
		t.Fatal(err)
	}

	for _, env := range []*testEnv{desk, laptop} {
		if blocked, err := statesync.Blocked(env.dataDir, "mybox"); err != nil || blocked {
			t.Errorf("mybox blocked %v (%v) after the resolve", blocked, err)
		}

		if st := loadState(t, env, "mybox"); st.VMID != "vm-laptop" {
			t.Errorf("mybox has VM %q, want laptop's version kept", st.VMID)
		}
	}
}
