package statesync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

// fixture is a bare repository the state is shared through, and the data
// directories of the machines that share it.
type fixture struct {
	t      *testing.T
	remote string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}

	remote := filepath.Join(t.TempDir(), "state.git")
	gitIn(t, "", "init", "-q", "--bare", "-b", "main", remote)

	return &fixture{t: t, remote: remote}
}

// gitIn runs git in dir, as a user would, and returns its output.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()

	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}

	cmd := exec.CommandContext(t.Context(), "git", args...)

	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t",
		"GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_NOSYSTEM=1", "HOME="+t.TempDir())

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}

	return strings.TrimSpace(string(out))
}

// machine is a data directory, as a machine named host has it.
type machine struct {
	t       *testing.T
	dir     string
	host    string
	removed []string
}

func (f *fixture) machine(host string) *machine {
	return &machine{t: f.t, dir: filepath.Join(f.t.TempDir(), host), host: host}
}

func (m *machine) opts() Options {
	return Options{Host: m.host, BoxGone: func(_ context.Context, name string) { m.removed = append(m.removed, name) }}
}

func (m *machine) open() *Repo {
	m.t.Helper()

	r, err := Open(m.t.Context(), m.dir, m.opts())
	if err != nil || r == nil {
		m.t.Fatalf("Open = %v, %v; want the shared state", r, err)
	}

	return r
}

// box makes a box in the data directory, as codebox does: its state, a key
// pair and a pinned host key.
func (m *machine) box(name string) {
	m.t.Helper()

	sshDir := filepath.Join(m.dir, name, "ssh")
	if err := sshkey.Generate(sshDir, slog.New(slog.DiscardHandler)); err != nil {
		m.t.Fatal(err)
	}

	m.write(name+"/ssh/known_hosts", "codebox-"+name+" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwqk4VuZE3+ZgbGsQeGc0F3m1Kz8hHn9rUq2s9KxR2p\n")
	m.setState(name, "up")
}

func (m *machine) setState(name, status string) {
	m.t.Helper()
	m.write(name+"/state.json", fmt.Sprintf(`{"schema_version": 2, "name": %q, "status": %q}`+"\n", name, status))
}

func (m *machine) write(p, content string) {
	m.t.Helper()

	full := filepath.Join(m.dir, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		m.t.Fatal(err)
	}

	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) read(p string) string {
	m.t.Helper()

	data, err := os.ReadFile(filepath.Join(m.dir, p))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}

	if err != nil {
		m.t.Fatal(err)
	}

	return string(data)
}

func (m *machine) exists(p string) bool {
	_, err := os.Lstat(filepath.Join(m.dir, p))

	return err == nil
}

func (m *machine) init(f *fixture) *Joined {
	m.t.Helper()

	j, err := Init(m.t.Context(), m.dir, f.remote, m.opts())
	if err != nil {
		m.t.Fatalf("%s: Init: %v", m.host, err)
	}

	return j
}

func (m *machine) pull() {
	m.t.Helper()

	if err := m.open().Pull(m.t.Context()); err != nil {
		m.t.Fatalf("%s: Pull: %v", m.host, err)
	}
}

func (m *machine) push(msg string) {
	m.t.Helper()

	if err := m.open().Push(m.t.Context(), msg); err != nil {
		m.t.Fatalf("%s: Push: %v", m.host, err)
	}
}

// remoteFiles returns the files of the remote's branch.
func (f *fixture) remoteFiles() []string {
	out := gitIn(f.t, f.remote, "ls-tree", "-r", "--name-only", "main")

	return strings.Fields(out)
}

// TestInit_PublishesThenJoins: a data directory with a box and a profile is
// published to an empty repository -- all but the box's private key -- and
// a data directory with no box joins it, and has all of it but the private
// key.
func TestInit_PublishesThenJoins(t *testing.T) {
	f := newFixture(t)
	a := f.machine("desk")
	a.box("mybox")
	a.write("profiles/python.yaml", "packages: [python3]\n")
	a.write("ssh_config", "Host codebox-mybox\n")

	j := a.init(f)
	if !j.Published || len(j.Boxes) != 1 {
		t.Errorf("Init = %+v, want mybox published", j)
	}

	want := []string{
		".codebox-state", ".gitignore", "mybox/ssh/id_ed25519.pub", "mybox/ssh/known_hosts",
		"mybox/state.json", "profiles/python.yaml",
	}
	if got := f.remoteFiles(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the repository has %q, want %q", got, want)
	}

	b := f.machine("laptop")
	b.write("profiles/go.yaml", "packages: [golang]\n")

	j = b.init(f)
	if j.Published || len(j.Boxes) != 1 {
		t.Errorf("Init = %+v, want mybox joined", j)
	}

	for _, p := range []string{"mybox/state.json", "mybox/ssh/id_ed25519.pub", "mybox/ssh/known_hosts", "profiles/python.yaml"} {
		if b.read(p) != a.read(p) {
			t.Errorf("%s on the joining machine differs", p)
		}
	}

	if b.exists("mybox/ssh/id_ed25519") {
		t.Error("the private key reached the joining machine")
	}

	if info, err := os.Stat(filepath.Join(b.dir, "mybox/state.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state.json joined with %v (%v), want 0600", info.Mode().Perm(), err)
	}

	// The joining machine's own profile is shared too.
	a.pull()

	if a.read("profiles/go.yaml") == "" {
		t.Error("the joining machine's profile was not shared")
	}
}

// TestInit_JoinsOnlyWithNoBoxes: a data directory with anything of a box --
// even a key alone -- does not join a repository with state, and is left
// as it was: not shared.
func TestInit_JoinsOnlyWithNoBoxes(t *testing.T) {
	f := newFixture(t)
	a := f.machine("desk")
	a.box("mybox")
	a.init(f)

	b := f.machine("laptop")
	b.write("other/ssh/id_ed25519.pub", "x\n")

	_, err := Init(t.Context(), b.dir, f.remote, b.opts())
	if !errors.Is(err, ErrNotEmpty) || !strings.Contains(err.Error(), "other") {
		t.Errorf("Init = %v, want ErrNotEmpty naming the box", err)
	}

	if b.exists(".git") || b.exists(markerFile) {
		t.Error("the refused data directory was left shared")
	}
}

// TestInit_RefusesAnotherRepository: a repository with anything but
// codebox's state is neither published to nor joined.
func TestInit_RefusesAnotherRepository(t *testing.T) {
	f := newFixture(t)

	work := t.TempDir()
	gitIn(t, "", "clone", "-q", f.remote, work)
	writeTestFile(t, filepath.Join(work, "README"), "a project\n")
	gitIn(t, work, "add", "README")
	gitIn(t, work, "commit", "-q", "-m", "x")
	gitIn(t, work, "push", "-q", "origin", "HEAD:main")

	b := f.machine("laptop")

	if _, err := Init(t.Context(), b.dir, f.remote, b.opts()); err == nil || b.exists(".git") {
		t.Errorf("Init = %v, .git left: %v; want it refused, and nothing left", err, b.exists(".git"))
	}
}

func writeTestFile(t *testing.T, p, content string) {
	t.Helper()

	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// shared returns two machines sharing state: desk, which published mybox,
// and laptop, which joined.
func shared(t *testing.T) (*fixture, *machine, *machine) {
	t.Helper()

	f := newFixture(t)
	a := f.machine("desk")
	a.box("mybox")
	a.init(f)

	b := f.machine("laptop")
	b.init(f)

	return f, a, b
}

// TestSync_ChangesFlowBothWays: what one machine changes and pushes, the
// other has once it pulls, a new box included; what each changed of
// different boxes, or the same way, merges without a conflict.
func TestSync_ChangesFlowBothWays(t *testing.T) {
	_, a, b := shared(t)

	a.setState("mybox", "down")
	a.push("down mybox")
	b.pull()

	if !strings.Contains(b.read("mybox/state.json"), `"down"`) {
		t.Fatalf("laptop has %s, want mybox down", b.read("mybox/state.json"))
	}

	// Each machine changes a box of its own, and both mybox the same way.
	b.box("other")
	b.setState("mybox", "up")
	b.push("up other")

	a.setState("mybox", "up")
	a.write("profiles/rust.yaml", "packages: [rust]\n")
	a.push("up mybox")
	b.pull()

	for _, m := range []*machine{a, b} {
		if m.read("other/state.json") == "" || m.read("profiles/rust.yaml") == "" ||
			!strings.Contains(m.read("mybox/state.json"), `"up"`) || m.exists(".conflicts") {
			t.Errorf("%s: other %q, rust %q, mybox %q, conflicts %v; want everything merged, no conflict", m.host,
				m.read("other/state.json"), m.read("profiles/rust.yaml"), m.read("mybox/state.json"), m.exists(".conflicts"))
		}
	}
}

// TestSync_AConflictBlocksTheBoxAlone: a box changed differently on two
// machines keeps the version the repository had first, and the other is set
// aside, with every file of it, and the box blocked on both machines, while
// another box goes on syncing. Choosing a version unblocks it everywhere.
func TestSync_AConflictBlocksTheBoxAlone(t *testing.T) {
	_, a, b := shared(t)
	b.box("other")
	b.push("up other")
	a.pull()

	a.setState("mybox", "down")
	a.push("down mybox")

	b.setState("mybox", "deleted")
	b.setState("other", "down")
	b.push("rm mybox")
	a.pull()

	for _, m := range []*machine{a, b} {
		if blocked, err := Blocked(m.dir, "mybox"); err != nil || !blocked {
			t.Errorf("%s: mybox blocked %v (%v), want blocked", m.host, blocked, err)
		}

		if blocked, _ := Blocked(m.dir, "other"); blocked || !strings.Contains(m.read("other/state.json"), `"down"`) {
			t.Errorf("%s: other blocked %v, state %s; want it synced", m.host, blocked, m.read("other/state.json"))
		}

		if !strings.Contains(m.read("mybox/state.json"), `"down"`) {
			t.Errorf("%s: mybox is %s, want the repository's version, down", m.host, m.read("mybox/state.json"))
		}
	}

	conflicts, err := Conflicts(b.dir)
	if err != nil || len(conflicts) != 1 || len(conflicts[0].Candidates) != 1 {
		t.Fatalf("conflicts = %+v, %v; want mybox, with laptop's version set aside", conflicts, err)
	}

	cand := conflicts[0].Candidates[0]
	if cand.Host != "laptop" || !strings.Contains(cand.Files["mybox/state.json"], `"deleted"`) ||
		cand.Files["mybox/ssh/id_ed25519.pub"] == "" || cand.Files["mybox/ssh/known_hosts"] == "" {
		t.Errorf("candidate = %+v, want laptop's mybox, every file of it", cand)
	}

	err = b.open().Resolve(t.Context(), "mybox", cand.ID, false, func(Resolution) (bool, error) { return true, nil })
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	a.pull()

	for _, m := range []*machine{a, b} {
		if blocked, _ := Blocked(m.dir, "mybox"); blocked || !strings.Contains(m.read("mybox/state.json"), `"deleted"`) {
			t.Errorf("%s: mybox blocked %v, state %s; want laptop's version, unblocked", m.host, blocked,
				m.read("mybox/state.json"))
		}
	}
}

// TestSync_DeletedAgainstChangedIsAConflict: a box deleted on one machine
// and changed on the other is a conflict, not a deletion, nor a change.
func TestSync_DeletedAgainstChangedIsAConflict(t *testing.T) {
	_, a, b := shared(t)

	if err := os.RemoveAll(filepath.Join(b.dir, "mybox")); err != nil {
		t.Fatal(err)
	}

	b.push("rm mybox")

	// desk, which created the box and has its private key, changed it.
	a.setState("mybox", "down")
	a.push("down mybox")

	conflicts, err := Conflicts(a.dir)
	if err != nil || len(conflicts) != 1 || len(conflicts[0].Current) != 0 || conflicts[0].Candidates[0].Deleted {
		t.Fatalf("conflicts = %+v, %v; want mybox deleted, desk's change set aside", conflicts, err)
	}

	if a.read("mybox/ssh/id_ed25519") == "" || len(a.removed) != 0 {
		t.Error("the box, and its private key, were removed though it is blocked")
	}
}

// TestSync_ABoxDeletedElsewhereIsRemoved: a box another machine deleted is
// removed here, its private key with it, and said so.
func TestSync_ABoxDeletedElsewhereIsRemoved(t *testing.T) {
	_, a, b := shared(t)
	b.write("mybox/ssh/id_ed25519", "not shared\n")

	if err := os.RemoveAll(filepath.Join(a.dir, "mybox")); err != nil {
		t.Fatal(err)
	}

	a.push("rm mybox")
	b.pull()

	if b.exists("mybox") || len(b.removed) != 1 {
		t.Errorf("mybox left: %v, removal reported %q", b.exists("mybox"), b.removed)
	}
}

// TestCommit_TheGuards: what codebox will not share is never committed: a
// private key in a public key's file, a link, a box's state naming another
// box.
func TestCommit_TheGuards(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, m *machine){
		"a private key as the public key": func(t *testing.T, m *machine) {
			m.write("mybox/ssh/id_ed25519.pub", m.read("mybox/ssh/id_ed25519"))
		},
		"a link": func(t *testing.T, m *machine) {
			if err := os.Remove(filepath.Join(m.dir, "mybox/state.json")); err != nil {
				t.Fatal(err)
			}

			if err := os.Symlink("/etc/passwd", filepath.Join(m.dir, "mybox/state.json")); err != nil {
				t.Fatal(err)
			}
		},
		"another box's state": func(t *testing.T, m *machine) {
			m.write("mybox/state.json", `{"name": "other"}`+"\n")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, a, _ := shared(t)
			before := f.remoteFiles()

			change(t, a)

			if err := a.open().Push(t.Context(), "x"); !errors.Is(err, ErrIntegrity) {
				t.Errorf("Push = %v, want ErrIntegrity", err)
			}

			if got := gitIn(t, a.dir, "rev-list", "--count", "main"); got != "1" {
				t.Errorf("%s commits on the branch, want the first alone", got)
			}

			if after := f.remoteFiles(); strings.Join(after, " ") != strings.Join(before, " ") {
				t.Errorf("the repository changed to %q", after)
			}
		})
	}
}

// TestPush_AForbiddenFileInAnEarlierCommit: a private key committed and then
// removed is still in the history a push sends: nothing is sent.
func TestPush_AForbiddenFileInAnEarlierCommit(t *testing.T) {
	f, a, _ := shared(t)
	before := gitIn(t, f.remote, "rev-parse", "main")

	gitIn(t, a.dir, "add", "-f", "mybox/ssh/id_ed25519")
	gitIn(t, a.dir, "commit", "-q", "-m", "oops")
	gitIn(t, a.dir, "rm", "-q", "--cached", "mybox/ssh/id_ed25519")
	gitIn(t, a.dir, "commit", "-q", "-m", "fixed")

	if err := a.open().Push(t.Context(), "x"); !errors.Is(err, ErrIntegrity) {
		t.Errorf("Push = %v, want ErrIntegrity", err)
	}

	if after := gitIn(t, f.remote, "rev-parse", "main"); after != before {
		t.Error("the history with the private key was sent")
	}
}

// TestPull_AForbiddenFileComingIn: a commit in the repository with a file
// codebox does not share is not taken: the local state is left as it was.
func TestPull_AForbiddenFileComingIn(t *testing.T) {
	f, a, b := shared(t)

	work := t.TempDir()
	gitIn(t, "", "clone", "-q", f.remote, work)
	writeTestFile(t, filepath.Join(work, "mybox", "evil.sh"), "#!/bin/sh\n")
	gitIn(t, work, "add", "-f", "mybox/evil.sh")
	gitIn(t, work, "commit", "-q", "-m", "x")
	gitIn(t, work, "push", "-q", "origin", "HEAD:main")

	if err := b.open().Pull(t.Context()); !errors.Is(err, ErrIntegrity) {
		t.Errorf("Pull = %v, want ErrIntegrity", err)
	}

	if b.exists("mybox/evil.sh") {
		t.Error("the file was taken")
	}

	_ = a
}

// TestPull_Unreachable: a repository that cannot be reached is said to be,
// and what this machine changed is committed, to be sent later.
func TestPull_Unreachable(t *testing.T) {
	f, a, _ := shared(t)
	a.setState("mybox", "down")

	if err := os.Rename(f.remote, f.remote+".gone"); err != nil {
		t.Fatal(err)
	}

	if err := a.open().Pull(t.Context()); !errors.Is(err, ErrUnreachable) {
		t.Errorf("Pull = %v, want ErrUnreachable", err)
	}

	if status := gitIn(t, a.dir, "status", "--porcelain"); status != "" {
		t.Errorf("uncommitted after the pull: %q", status)
	}

	if err := os.Rename(f.remote+".gone", f.remote); err != nil {
		t.Fatal(err)
	}

	a.pull()

	if got := gitIn(t, f.remote, "show", "main:mybox/state.json"); !strings.Contains(got, `"down"`) {
		t.Errorf("the repository has %s, want the change sent once it could be", got)
	}
}

// TestPull_ABoxAnotherCommandIsChanging: a box another command on this
// machine holds is neither committed nor overwritten: the sync waits for it.
func TestPull_ABoxAnotherCommandIsChanging(t *testing.T) {
	_, a, b := shared(t)
	a.setState("mybox", "down")
	a.push("down mybox")

	unlock, err := state.LockBox(b.dir, "mybox")
	if err != nil {
		t.Fatal(err)
	}

	b.setState("mybox", "creating")

	if err := b.open().Pull(t.Context()); !errors.Is(err, ErrBusy) {
		t.Errorf("Pull = %v, want ErrBusy", err)
	}

	if !strings.Contains(b.read("mybox/state.json"), `"creating"`) {
		t.Errorf("mybox was overwritten: %s", b.read("mybox/state.json"))
	}

	_ = unlock()

	// Once the other command is done, its change is a conflict.
	b.pull()

	if blocked, _ := Blocked(b.dir, "mybox"); !blocked {
		t.Error("mybox, changed on both machines, is not blocked")
	}
}

// cutShort leaves laptop as a merge of desk's change to mybox, cut short
// as its files were being written, leaves it: the journal written, mybox's
// state written, and its known_hosts not.
func cutShort(t *testing.T, a, b *machine) {
	t.Helper()

	a.setState("mybox", "down")
	a.write("mybox/ssh/known_hosts", "codebox-mybox ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwqk4VuZE3+ZgbGsQeGc0F3m1Kz8hHn9rUq2s9KxR2q\n")
	a.push("down mybox")

	r := b.open()
	if err := r.fetch(t.Context()); err != nil {
		t.Fatal(err)
	}

	tip, _ := r.remoteTip(t.Context())
	if err := r.writeJournal(tip); err != nil {
		t.Fatal(err)
	}

	b.write("mybox/state.json", a.read("mybox/state.json"))
}

// TestRecover_FinishesAMergeCutShort: a merge cut short as its files were
// being written is finished by the next command, before anything is
// committed: the box's files are not committed half written.
func TestRecover_FinishesAMergeCutShort(t *testing.T) {
	f, a, b := shared(t)
	cutShort(t, a, b)

	b.pull()

	for _, p := range []string{"mybox/state.json", "mybox/ssh/known_hosts"} {
		if got := gitIn(t, f.remote, "show", "main:"+p); got != strings.TrimSpace(a.read(p)) || b.read(p) != a.read(p) {
			t.Errorf("%s: repository %q, laptop %q; want desk's", p, got, b.read(p))
		}
	}

	if blocked, _ := Blocked(b.dir, "mybox"); blocked {
		t.Error("a merge finished blocked the box")
	}
}

// TestRecover_SetsAsideAChangeMadeMeanwhile: a merge cut short let go of the
// box's lock, and a command changed the box before the merge was finished:
// what it changed is not overwritten, but set aside, and the box blocked.
func TestRecover_SetsAsideAChangeMadeMeanwhile(t *testing.T) {
	_, a, b := shared(t)
	cutShort(t, a, b)

	// A command that had brought the state up to date before the merge
	// began creates a VM for the box, and records it.
	b.write("mybox/state.json", `{"schema_version": 3, "name": "mybox", "status": "up", "vm_id": "vm-new"}`+"\n")

	b.pull()

	if blocked, _ := Blocked(b.dir, "mybox"); !blocked {
		t.Fatal("the box changed meanwhile is not blocked")
	}

	conflicts, err := Conflicts(b.dir)
	if err != nil || len(conflicts) != 1 || len(conflicts[0].Candidates) != 1 ||
		!strings.Contains(conflicts[0].Candidates[0].Files["mybox/state.json"], "vm-new") {
		t.Fatalf("conflicts = %+v, %v; want laptop's VM set aside", conflicts, err)
	}

	if !strings.Contains(b.read("mybox/state.json"), `"down"`) {
		t.Errorf("mybox is %s, want the repository's version", b.read("mybox/state.json"))
	}
}

func TestOpen_NotShared(t *testing.T) {
	r, err := Open(t.Context(), t.TempDir(), Options{})
	if r != nil || err != nil {
		t.Errorf("Open = %v, %v; want nil, nil", r, err)
	}
}

func TestUnitOf(t *testing.T) {
	for p, want := range map[string]string{
		"mybox/state.json":           "box mybox",
		"mybox/ssh/id_ed25519.pub":   "box mybox",
		"mybox/ssh/known_hosts":      "box mybox",
		".conflicts/box-my-box.json": "box my-box",
		"profiles/py.yaml":           "profile py",
		".conflicts/profile-py.json": "profile py",
		".codebox-state":             ".codebox-state",
		"mybox/ssh/id_ed25519":       "",
		"mybox/other":                "",
		"profiles/../x.yaml":         "",
		"ssh/state.json":             "",
		".locks/mybox.lock":          "",
		"Mybox/state.json":           "",
		".conflicts/box-MY.json":     "",
		".conflicts/other-x.json":    "",
	} {
		u, ok := unitOf(p)
		if got := map[bool]string{true: u.String(), false: ""}[ok]; got != want {
			t.Errorf("unitOf(%q) = %q, want %q", p, got, want)
		}
	}
}

// TestNoGit: with no git, shared state says so; unshared state needs none.
func TestNoGit(t *testing.T) {
	t.Setenv("PATH", "")

	_, err := Init(context.Background(), t.TempDir(), "/nowhere", Options{Host: "h"})
	if !errors.Is(err, errNoGit) {
		t.Errorf("Init = %v, want errNoGit", err)
	}
}

// TestResolve_KeepingTheDeletedVersion: a box kept deleted is removed, its
// private key with it, on the machine that resolved it and on the others.
func TestResolve_KeepingTheDeletedVersion(t *testing.T) {
	_, a, b := shared(t)

	if err := os.RemoveAll(filepath.Join(b.dir, "mybox")); err != nil {
		t.Fatal(err)
	}

	b.push("rm mybox")

	a.setState("mybox", "down")
	a.push("down mybox")

	err := a.open().Resolve(t.Context(), "mybox", "current", false, func(r Resolution) (bool, error) {
		if r.Keep != "current" || len(r.Conflict.Current) != 0 || len(r.Conflict.Candidates) != 1 {
			t.Errorf("asked about %+v, want the deletion kept over desk's change", r)
		}

		return true, nil
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	b.pull()

	for _, m := range []*machine{a, b} {
		if m.exists("mybox") || m.exists(".conflicts/box-mybox.json") {
			t.Errorf("%s: mybox left: %v, its conflict: %v", m.host, m.exists("mybox"), m.exists(".conflicts/box-mybox.json"))
		}
	}

	if len(a.removed) != 1 {
		t.Errorf("desk reported %q removed, want mybox", a.removed)
	}
}

// TestResolve_Declined: nothing changes until the choice is confirmed.
func TestResolve_Declined(t *testing.T) {
	f, a, b := shared(t)

	a.setState("mybox", "down")
	a.push("down mybox")
	b.setState("mybox", "deleted")
	b.push("rm mybox")

	before := gitIn(t, f.remote, "rev-parse", "main")

	err := b.open().Resolve(t.Context(), "mybox", "current", false, func(Resolution) (bool, error) { return false, nil })
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if blocked, _ := Blocked(b.dir, "mybox"); !blocked || gitIn(t, f.remote, "rev-parse", "main") != before {
		t.Error("a declined resolve changed something")
	}

	err = b.open().Resolve(t.Context(), "mybox", "nosuchversion", false, func(Resolution) (bool, error) {
		t.Error("asked about a version that is not there")

		return true, nil
	})
	if err == nil {
		t.Error("Resolve kept a version that is not there")
	}
}

// TestSync_AProfileConflict: a profile changed differently on two machines
// is blocked, apart from the boxes, and resolved by its name.
func TestSync_AProfileConflict(t *testing.T) {
	_, a, b := shared(t)
	a.write("profiles/py.yaml", "packages: [python3]\n")
	a.push("add py")
	b.pull()

	a.write("profiles/py.yaml", "packages: [python3, pip]\n")
	a.push("change py")
	b.write("profiles/py.yaml", "packages: [python3, uv]\n")
	b.push("change py")

	if blocked, err := ProfileBlocked(b.dir, "py"); err != nil || !blocked {
		t.Fatalf("py blocked %v (%v), want blocked", blocked, err)
	}

	if blocked, _ := Blocked(b.dir, "mybox"); blocked {
		t.Error("a profile's conflict blocked a box")
	}

	conflicts, err := Conflicts(b.dir)
	if err != nil || len(conflicts) != 1 || conflicts[0].Kind != "profile" {
		t.Fatalf("conflicts = %+v, %v; want profile py", conflicts, err)
	}

	id := conflicts[0].Candidates[0].ID
	if err := b.open().Resolve(t.Context(), "profile:py", id, false, func(Resolution) (bool, error) {
		return true, nil
	}); err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	a.pull()

	if got := a.read("profiles/py.yaml"); !strings.Contains(got, "uv") {
		t.Errorf("py is %q, want laptop's version", got)
	}
}

// TestCommit_KeptForLater: what is committed while the repository cannot be
// reached is sent by the next command that reaches it.
func TestCommit_KeptForLater(t *testing.T) {
	f, a, _ := shared(t)

	if err := os.Rename(f.remote, f.remote+".gone"); err != nil {
		t.Fatal(err)
	}

	a.setState("mybox", "down")

	if err := a.open().Commit(t.Context(), "down mybox"); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	if err := os.Rename(f.remote+".gone", f.remote); err != nil {
		t.Fatal(err)
	}

	st := a.open().Status(t.Context())
	if st.FetchErr != nil || st.Ahead != 1 || len(st.Uncommitted) != 0 {
		t.Errorf("status = %+v, want one change to send, none uncommitted", st)
	}

	a.pull()

	if got := gitIn(t, f.remote, "show", "main:mybox/state.json"); !strings.Contains(got, `"down"`) {
		t.Errorf("the repository has %s, want the change sent", got)
	}
}

// TestStatus: how the state stands, even when the repository cannot be
// reached.
func TestStatus(t *testing.T) {
	f, a, b := shared(t)
	a.setState("mybox", "down")
	a.push("down mybox")
	b.write("profiles/py.yaml", "packages: [python3]\n")

	st := b.open().Status(t.Context())
	if st.Remote != f.remote || st.Branch != "main" || st.Behind != 1 || st.Ahead != 0 ||
		strings.Join(st.Uncommitted, " ") != "profiles/py.yaml" || st.FetchErr != nil {
		t.Errorf("status = %+v, want 1 behind, py uncommitted", st)
	}

	if err := os.Rename(f.remote, f.remote+".gone"); err != nil {
		t.Fatal(err)
	}

	if st := b.open().Status(t.Context()); !errors.Is(st.FetchErr, ErrUnreachable) || st.Behind != 1 {
		t.Errorf("status = %+v, want the repository unreachable, and 1 behind as of the last fetch", st)
	}
}

// TestInit_Refusals: an unreachable repository, or one with a profile of the
// same name but different, is joined by no one, and leaves nothing shared.
func TestInit_Refusals(t *testing.T) {
	f := newFixture(t)
	a := f.machine("desk")
	a.write("profiles/py.yaml", "packages: [python3]\n")
	a.init(f)

	b := f.machine("laptop")
	b.write("profiles/py.yaml", "packages: [golang]\n")

	if _, err := Init(t.Context(), b.dir, f.remote, b.opts()); err == nil || !strings.Contains(err.Error(), "py") {
		t.Errorf("Init = %v, want it refused, naming the profile", err)
	}

	if _, err := Init(t.Context(), b.dir, f.remote+".nowhere", b.opts()); !errors.Is(err, ErrUnreachable) {
		t.Errorf("Init = %v, want ErrUnreachable", err)
	}

	if b.exists(".git") || b.exists(markerFile) || b.exists(ignoreFile) || b.read("profiles/py.yaml") != "packages: [golang]\n" {
		t.Error("a refused Init left something shared, or changed")
	}
}

// TestPull_AForbiddenCommitOfItsOwn: a commit of this machine's that is not
// to be sent is reported by Pull too, which commands go on from.
func TestPull_AForbiddenCommitOfItsOwn(t *testing.T) {
	_, a, _ := shared(t)

	gitIn(t, a.dir, "add", "-f", "mybox/ssh/id_ed25519")
	gitIn(t, a.dir, "commit", "-q", "-m", "oops")

	if err := a.open().Pull(t.Context()); !errors.Is(err, ErrIntegrity) {
		t.Errorf("Pull = %v, want ErrIntegrity", err)
	}
}

// TestIgnore: git status shows the shared files that changed, and nothing
// else of the data directory.
func TestIgnore(t *testing.T) {
	_, a, _ := shared(t)

	for _, p := range []string{
		"ssh_config", "mutagen/daemon/x", ".locks/mybox.lock", "mybox/ssh/id_ed25519.old", "mybox/notes",
		"stray", "other/state.json.tmp",
		"profiles/py.yaml", ".conflicts/box-x.json", "other/state.json", "other/ssh/id_ed25519.pub", "other/ssh/known_hosts",
	} {
		a.write(p, "x\n")
	}

	a.setState("mybox", "down")

	got := strings.Split(gitIn(t, a.dir, "status", "--porcelain", "--untracked-files=all"), "\n")
	// gitIn trims the leading space of the first line.
	want := []string{
		"M mybox/state.json", "?? .conflicts/box-x.json", "?? other/ssh/id_ed25519.pub", "?? other/ssh/known_hosts",
		"?? other/state.json", "?? profiles/py.yaml",
	}

	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("git status = %q, want %q", got, want)
	}
}

// TestSync_TheSameChangeOnBoth: a box changed the same way on two machines,
// but for when each recorded it, is not a conflict: the repository's
// version is kept. One changed in anything else is.
func TestSync_TheSameChangeOnBoth(t *testing.T) {
	for name, laptopStatus := range map[string]string{"the same change": "down", "another change": "up"} {
		t.Run(name, func(t *testing.T) {
			_, a, b := shared(t)

			state := `{"schema_version": 3, "name": "mybox", "status": %q, "updated_at": %q}` + "\n"

			a.write("mybox/state.json", fmt.Sprintf(state, "down", "2026-12-08T10:00:00Z"))
			a.push("down mybox")
			b.write("mybox/state.json", fmt.Sprintf(state, laptopStatus, "2026-12-08T10:00:05Z"))
			b.push("down mybox")

			blocked, err := Blocked(b.dir, "mybox")
			if err != nil || blocked != (laptopStatus != "down") {
				t.Errorf("blocked %v (%v), want %v", blocked, err, laptopStatus != "down")
			}

			if got := b.read("mybox/state.json"); got != a.read("mybox/state.json") {
				t.Errorf("laptop has %s, want desk's version, which reached the repository first", got)
			}
		})
	}
}

func TestLastLines(t *testing.T) {
	for in, want := range map[string]string{
		"":                               "",
		"fatal: one\n":                   "fatal: one",
		"a\n\n  b  \nc\nd\n":             "b; c; d",
		"fatal: x\nfatal: y\n\nPlease\n": "fatal: x; fatal: y; Please",
	} {
		if got := lastLines(in, 3); got != want {
			t.Errorf("lastLines(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRecover_AfterTheBranchMoved: an apply cut short after it moved the
// branch, but not the index, is finished by bringing the index there too: a
// box the merge deleted is not committed back.
func TestRecover_AfterTheBranchMoved(t *testing.T) {
	f, a, b := shared(t)

	if err := os.RemoveAll(filepath.Join(a.dir, "mybox")); err != nil {
		t.Fatal(err)
	}

	a.push("rm mybox")

	r := b.open()
	if err := r.fetch(t.Context()); err != nil {
		t.Fatal(err)
	}

	tip, _ := r.remoteTip(t.Context())
	if err := r.writeJournal(tip); err != nil {
		t.Fatal(err)
	}

	if err := os.RemoveAll(filepath.Join(b.dir, "mybox")); err != nil {
		t.Fatal(err)
	}

	gitIn(t, b.dir, "update-ref", "refs/heads/main", tip)

	b.pull()
	b.push("x")

	if got := f.remoteFiles(); slices.ContainsFunc(got, func(p string) bool { return strings.HasPrefix(p, "mybox/") }) {
		t.Errorf("the repository has %q, want mybox gone", got)
	}
}

// TestResolve_ADeletionReachesAMachineWithTheConflict: a box kept deleted is
// unblocked, and gone, on a machine that had the conflict too.
func TestResolve_ADeletionReachesAMachineWithTheConflict(t *testing.T) {
	f, a, b := shared(t)

	if err := os.RemoveAll(filepath.Join(b.dir, "mybox")); err != nil {
		t.Fatal(err)
	}

	b.push("rm mybox")
	a.setState("mybox", "down")
	a.push("down mybox")
	b.pull()

	if blocked, _ := Blocked(b.dir, "mybox"); !blocked {
		t.Fatal("laptop does not have the conflict")
	}

	if err := a.open().Resolve(t.Context(), "mybox", "current", false, func(Resolution) (bool, error) {
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}

	b.pull()
	b.push("x")

	if blocked, _ := Blocked(b.dir, "mybox"); blocked || b.exists("mybox") {
		t.Errorf("laptop: blocked %v, mybox left %v; want it gone", blocked, b.exists("mybox"))
	}

	if got := f.remoteFiles(); slices.Contains(got, ".conflicts/box-mybox.json") {
		t.Errorf("the repository has %q, want the conflict gone", got)
	}
}

// TestSync_ADeletedBoxLeavesWhatIsNotCodebox's: a box's directory that
// holds files codebox did not make keeps them, and itself, when the box is
// deleted.
func TestSync_ADeletedBoxLeavesWhatIsNotCodebox(t *testing.T) {
	_, a, b := shared(t)
	b.write("backups/notes.txt", "mine\n")

	a.box("backups")
	a.push("up backups")
	b.pull()

	if b.read("backups/state.json") == "" {
		t.Fatal("laptop did not take the box")
	}

	if err := os.RemoveAll(filepath.Join(a.dir, "backups")); err != nil {
		t.Fatal(err)
	}

	a.push("rm backups")
	b.pull()

	if b.read("backups/notes.txt") != "mine\n" || b.exists("backups/state.json") || b.exists("backups/ssh") {
		t.Errorf("notes %q, state left %v, ssh left %v; want the notes alone kept", b.read("backups/notes.txt"),
			b.exists("backups/state.json"), b.exists("backups/ssh"))
	}
}

// TestSync_ABoxCreatedAfresh: a box another machine deleted and created
// again under the same name, between two pulls, has what this machine kept
// of the box that was retired: its private key, which does not pair with
// the new public key, and its file sync and ssh_config entry.
func TestSync_ABoxCreatedAfresh(t *testing.T) {
	_, a, b := shared(t)

	if err := os.RemoveAll(filepath.Join(b.dir, "mybox")); err != nil {
		t.Fatal(err)
	}

	b.push("rm mybox")
	b.box("mybox")
	b.push("up mybox")

	a.pull()

	if a.exists("mybox/ssh/id_ed25519") || a.read("mybox/ssh/id_ed25519.pub") != b.read("mybox/ssh/id_ed25519.pub") ||
		!slices.Equal(a.removed, []string{"mybox"}) {
		t.Errorf("old key left %v, retired %q; want the new box's key alone, the old one retired",
			a.exists("mybox/ssh/id_ed25519"), a.removed)
	}
}

// TestInit_StartsOverAnInitCutShort: an Init cut short leaves the state
// unshared, and the next one starts over, taking the repository's files it
// had written as none of this machine's own.
func TestInit_StartsOverAnInitCutShort(t *testing.T) {
	f, a, _ := shared(t)
	c := f.machine("tablet")

	r := newRepo(c.dir, defaultBranch, c.opts())
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := r.initRepo(t.Context(), f.remote); err != nil {
		t.Fatal(err)
	}

	c.write("mybox/state.json", a.read("mybox/state.json"))

	if _, err := Open(t.Context(), c.dir, c.opts()); err != nil {
		t.Fatalf("Open = %v; want the state still unshared", err)
	}

	if j := c.init(f); len(j.Boxes) != 1 || c.read("mybox/ssh/known_hosts") == "" {
		t.Errorf("Init = %+v, want mybox joined", j)
	}
}

// TestInit_PublishesOnlyToAnEmptyRepository: a repository with tags alone is
// not empty, and a data directory with a .gitignore of its own is not
// published from.
func TestInit_PublishesOnlyToAnEmptyRepository(t *testing.T) {
	f := newFixture(t)

	a := f.machine("desk")
	a.box("mybox")
	a.write(".gitignore", "*.bak\n")

	if _, err := Init(t.Context(), a.dir, f.remote, a.opts()); err == nil || a.read(".gitignore") != "*.bak\n" {
		t.Errorf("Init = %v, .gitignore %q; want it refused, and left", err, a.read(".gitignore"))
	}

	work := t.TempDir()
	gitIn(t, "", "clone", "-q", f.remote, work)
	writeTestFile(t, filepath.Join(work, "README"), "x\n")
	gitIn(t, work, "add", "README")
	gitIn(t, work, "commit", "-q", "-m", "x")
	gitIn(t, work, "tag", "v1")
	gitIn(t, work, "push", "-q", "origin", "v1")

	b := f.machine("laptop")
	b.box("other")

	if _, err := Init(t.Context(), b.dir, f.remote, b.opts()); err == nil || b.exists(".git") {
		t.Errorf("Init = %v; want a repository with a tag not published to", err)
	}
}

// TestValidate_RepositoryFiles: what the repository's own files must be,
// and a public key file, and a conflict record.
func TestValidate_RepositoryFiles(t *testing.T) {
	r := newRepo(t.TempDir(), "main", Options{})
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwqk4VuZE3+ZgbGsQeGc0F3m1Kz8hHn9rUq2s9KxR2p"

	for name, tt := range map[string]struct {
		path, content string
		ok            bool
	}{
		"the .gitignore":        {ignoreFile, ignoreContents, true},
		"another .gitignore":    {ignoreFile, "*\n", false},
		"a public key":          {"b/" + publicKeyFile, pub + " c\n", true},
		"a key with options":    {"b/" + publicKeyFile, "command=\"x\" " + pub + "\n", false},
		"a key after a comment": {"b/" + publicKeyFile, "# x\n" + pub + "\n", false},
		"two keys":              {"b/" + publicKeyFile, pub + "\n" + pub + "\n", false},
		"a record":              {".conflicts/box-b.json", `{"unit":"box b","candidates":[{"id":"0123456789ab","deleted":true}]}`, true},
		"another unit's record": {".conflicts/box-b.json", `{"unit":"box c","candidates":[]}`, false},
		"a record's ID twice":   {".conflicts/box-b.json", `{"unit":"box b","candidates":[{"id":"0123456789ab","deleted":true},{"id":"0123456789ab","deleted":true}]}`, false},
		"a version of no files": {".conflicts/box-b.json", `{"unit":"box b","candidates":[{"id":"0123456789ab"}]}`, false},
		"a version not hex":     {".conflicts/box-b.json", `{"unit":"box b","candidates":[{"id":"../x","deleted":true}]}`, false},
	} {
		if err := validateFile(tt.path, []byte(tt.content)); (err == nil) != tt.ok {
			t.Errorf("%s: validateFile = %v, want ok %v", name, err, tt.ok)
		}
	}

	m, _ := markerContents("other")
	if err := r.validateTree(t.Context(), "x", tree{
		markerFile: {mode: "100644", oid: hashOf(t, r, m)},
		ignoreFile: {mode: "100644", oid: hashOf(t, r, []byte(ignoreContents))},
	}); !errors.Is(err, ErrIntegrity) {
		t.Errorf("a marker for another branch: %v, want ErrIntegrity", err)
	}
}

func hashOf(t *testing.T, r *Repo, data []byte) string {
	t.Helper()

	gitIn(t, r.dir, "init", "-q")

	oid, err := r.hashObject(t.Context(), data)
	if err != nil {
		t.Fatal(err)
	}

	return oid
}

// TestPush_RefusedByTheRepository: a push the repository refuses for
// anything but having moved on is not taken for one that could not reach
// it, nor for a race to merge; nor is a repository without the branch.
func TestPush_RefusedByTheRepository(t *testing.T) {
	f, a, _ := shared(t)

	hook := filepath.Join(f.remote, "hooks", "pre-receive")
	writeTestFile(t, hook, "#!/bin/sh\necho no >&2\nexit 1\n")

	if err := os.Chmod(hook, 0o700); err != nil {
		t.Fatal(err)
	}

	a.setState("mybox", "down")

	err := a.open().Push(t.Context(), "down")
	if err == nil || errors.Is(err, ErrUnreachable) || errors.Is(err, errRejected) {
		t.Errorf("Push = %v, want it refused, not unreachable nor rejected", err)
	}

	gitIn(t, f.remote, "update-ref", "-d", "refs/heads/main")

	if err := a.open().Pull(t.Context()); err == nil || errors.Is(err, ErrUnreachable) {
		t.Errorf("Pull = %v, want a repository with no branch refused, not unreachable", err)
	}
}
