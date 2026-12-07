package mutagen_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/sshconfig"
)

func TestSessionName(t *testing.T) {
	t.Parallel()

	name := mutagen.SessionName("mybox", "./src", "~/src")

	if again := mutagen.SessionName("mybox", "./src", "~/src"); again != name {
		t.Errorf("same inputs gave %q and %q, want one name", name, again)
	}

	if other := mutagen.SessionName("mybox", "./config", "~/config"); other == name {
		t.Errorf("different paths both gave %q", name)
	}

	if other := mutagen.SessionName("box2", "./src", "~/src"); other == name {
		t.Errorf("different boxes both gave %q", name)
	}

	suffix, ok := strings.CutPrefix(name, "codebox-mybox-")
	if !ok || len(suffix) != 8 {
		t.Errorf("name = %q, want codebox-mybox- and an 8-character hash", name)
	}
}

func TestParsePathPair_Valid(t *testing.T) {
	tests := []struct {
		input      string
		wantLocal  string
		wantRemote string
	}{
		{"./src:~/src", "./src", "~/src"},
		{"/abs/local:/abs/remote", "/abs/local", "/abs/remote"},
		{"./a:b", "./a", "b"},
	}

	for _, tt := range tests {
		local, remote, err := mutagen.ParsePathPair(tt.input)
		if err != nil {
			t.Errorf("ParsePathPair(%q): unexpected error: %v", tt.input, err)
			continue
		}

		if local != tt.wantLocal {
			t.Errorf("ParsePathPair(%q) local = %q, want %q", tt.input, local, tt.wantLocal)
		}

		if remote != tt.wantRemote {
			t.Errorf("ParsePathPair(%q) remote = %q, want %q", tt.input, remote, tt.wantRemote)
		}
	}
}

func TestParsePathPair_RejectsAnIncompletePair(t *testing.T) {
	t.Parallel()

	for _, arg := range []string{"nocolon", ":~/remote", "./local:"} {
		if _, _, err := mutagen.ParsePathPair(arg); err == nil {
			t.Errorf("ParsePathPair(%q) accepted an incomplete pair", arg)
		}
	}
}

func TestCreateArgs(t *testing.T) {
	t.Parallel()

	args := mutagen.CreateArgsForTest(mutagen.CreateOpts{
		Box:        "mybox",
		LocalPath:  "/home/me/project",
		RemotePath: "/home/dev/project",
		HostAlias:  "codebox-mybox.0123456789abcdef",
		SyncMode:   "two-way-safe",
	})

	joined := strings.Join(args, " ")

	// Every label must be present: codebox finds its own sessions by them,
	// and a missing one makes stop/pause/resume silently match nothing.
	for _, label := range []string{mutagen.LabelManaged, mutagen.LabelBoxKey + "=mybox"} {
		if !strings.Contains(joined, "--label "+label) {
			t.Errorf("args missing the label %s: %v", label, args)
		}
	}

	if !strings.Contains(joined, "--sync-mode two-way-safe") {
		t.Errorf("args missing the sync mode: %v", args)
	}

	// The remote endpoint must go through the SSH host alias so mutagen picks
	// up the identity file and port from the generated config.
	if !strings.Contains(joined, "codebox-mybox.0123456789abcdef:/home/dev/project") {
		t.Errorf("args missing the aliased remote endpoint: %v", args)
	}

	if !strings.Contains(joined, "/home/me/project") {
		t.Errorf("args missing the local path: %v", args)
	}
}

// TestSelector matches a box's sessions by its name, and every box's by the
// label every session has: the data directory's daemon has no others.
func TestSelector(t *testing.T) {
	t.Parallel()

	if got, want := mutagen.Selector("mybox"), "codebox-box=mybox"; got != want {
		t.Errorf("Selector(mybox) = %q, want %q", got, want)
	}

	if got, want := mutagen.Selector(""), "codebox=true"; got != want {
		t.Errorf("Selector() = %q, want %q", got, want)
	}
}

// fakeList has the fake mutagen list every session, as 'mutagen sync list'
// does: none, unless FAKE_MUTAGEN_SESSIONS is set.
const fakeList = "if [ \"$*\" = 'sync list' ]; then\n" +
	"  if [ -n \"$FAKE_MUTAGEN_SESSIONS\" ]; then printf -- '-----\\nName: s\\n-----\\n'\n" +
	"  else printf -- '-----\\nNo synchronization sessions found\\n-----\\n'; fi\nfi\n"

// call is one run of the fake mutagen: the daemon it was pointed at, the ssh
// it would run, and its arguments.
type call struct {
	dataDir, sshPath, args string
}

// fakeTools puts on PATH, alone, a mutagen that records every run in a log,
// and lists sessions as fakeList says, and an ssh and an scp that print their
// arguments, one to a line. The
// directory has a space and a quote in its path, which the wrappers must
// carry. It returns a function that reads the log.
func fakeTools(t *testing.T) (calls func() []call, bin string) {
	t.Helper()

	bin = filepath.Join(t.TempDir(), "tool's bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	log := filepath.Join(t.TempDir(), "log")

	for name, script := range map[string]string{
		"mutagen": "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$MUTAGEN_DATA_DIRECTORY\" \"$MUTAGEN_SSH_PATH\" \"$*\" >> '" + log + "'\n" +
			fakeList,
		"ssh": "#!/bin/sh\nprintf '%s\\n' \"$@\"\n",
		"scp": "#!/bin/sh\nprintf '%s\\n' \"$@\"\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatalf("writing fake %s: %v", name, err)
		}
	}

	t.Setenv("PATH", bin)

	return func() []call {
		t.Helper()

		data, err := os.ReadFile(log)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			t.Fatalf("reading the log: %v", err)
		}

		var calls []call

		for line := range strings.Lines(string(data)) {
			fields := strings.SplitN(strings.TrimSuffix(line, "\n"), "|", 3)
			calls = append(calls, call{dataDir: fields[0], sshPath: fields[1], args: fields[2]})
		}

		return calls
	}, bin
}

// shortTempDir returns a temporary directory with a short path. One from
// t.TempDir, named after the test, can be too long for the daemon's socket.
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

func newDaemon(t *testing.T, dataDir string) *mutagen.Daemon {
	t.Helper()

	d, err := mutagen.NewDaemon(dataDir, mutagen.Streams{Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}},
		slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}

	return d
}

// TestDaemon_EveryCommandGoesToTheDataDirectorysOwnDaemon: each mutagen
// command is pointed at the data directory's daemon -- absolute, as mutagen
// requires, whatever the environment says -- and has it run codebox's ssh
// and scp.
func TestDaemon_EveryCommandGoesToTheDataDirectorysOwnDaemon(t *testing.T) {
	calls, _ := fakeTools(t)

	base := shortTempDir(t)
	t.Chdir(base)
	t.Setenv("MUTAGEN_DATA_DIRECTORY", filepath.Join(base, "elsewhere"))
	t.Setenv("MUTAGEN_SSH_PATH", filepath.Join(base, "elsewhere"))

	d := newDaemon(t, "my data")
	ctx := context.Background()

	for _, run := range []func() error{
		func() error {
			return d.CreateSession(ctx, mutagen.CreateOpts{
				Box: "mybox", LocalPath: "/l", RemotePath: "/r", HostAlias: "codebox-mybox.0123456789abcdef", SyncMode: "two-way-safe",
			})
		},
		func() error { return d.StopSessions(ctx, "mybox") },
		func() error { return d.PauseSessions(ctx, "mybox") },
		func() error { return d.ResumeSessions(ctx, "mybox") },
		func() error { return d.ListSessions(ctx, "mybox") },
		func() error { return d.ListSessions(ctx, "") },
	} {
		if err := run(); err != nil {
			t.Fatalf("mutagen: %v", err)
		}
	}

	dir := filepath.Join(base, "my data", "mutagen")

	got := calls()

	wantArgs := []string{
		"sync create --name " + mutagen.SessionName("mybox", "/l", "/r") +
			" --sync-mode two-way-safe --label codebox=true --label codebox-box=mybox /l codebox-mybox.0123456789abcdef:/r",
		"sync terminate --label-selector codebox-box=mybox",
		// Whether the daemon has a session left, and it has none.
		"sync list",
		"daemon stop",
		"sync pause --label-selector codebox-box=mybox",
		"sync resume --label-selector codebox-box=mybox",
		"sync list --label-selector codebox-box=mybox",
		"sync list --label-selector codebox=true",
	}

	if len(got) != len(wantArgs) {
		t.Fatalf("mutagen ran %d times: %+v, want %d", len(got), got, len(wantArgs))
	}

	for i, c := range got {
		if c != (call{dataDir: dir, sshPath: filepath.Join(dir, "bin"), args: wantArgs[i]}) {
			t.Errorf("run %d = %+v, want %q against %s", i, c, wantArgs[i], dir)
		}
	}
}

// TestStopSessions_StopsAnIdleDaemon: once a box's sessions are terminated, a
// daemon with no session left is stopped -- unless another codebox process
// holds it, as 'filesync start' does until it has created its sessions.
func TestStopSessions_StopsAnIdleDaemon(t *testing.T) {
	for name, tt := range map[string]struct {
		sessions bool
		held     bool
		want     []string
	}{
		"no session left": {want: []string{"sync terminate --label-selector codebox-box=mybox", "sync list", "daemon stop"}},
		"sessions left": {
			sessions: true, want: []string{"sync terminate --label-selector codebox-box=mybox", "sync list"},
		},
		"held by another process": {held: true, want: []string{"sync terminate --label-selector codebox-box=mybox"}},
	} {
		t.Run(name, func(t *testing.T) {
			calls, _ := fakeTools(t)

			if tt.sessions {
				t.Setenv("FAKE_MUTAGEN_SESSIONS", "1")
			}

			dataDir := shortTempDir(t)

			if tt.held {
				release, err := newDaemon(t, dataDir).Hold(context.Background())
				if err != nil {
					t.Fatalf("Hold: %v", err)
				}

				t.Cleanup(func() { _ = release() })
			}

			if err := newDaemon(t, dataDir).StopSessions(context.Background(), "mybox"); err != nil {
				t.Fatalf("StopSessions: %v", err)
			}

			var got []string
			for _, c := range calls() {
				got = append(got, c.args)
			}

			if !slices.Equal(got, tt.want) {
				t.Errorf("mutagen ran %q, want %q", got, tt.want)
			}
		})
	}
}

// TestNoSessions reads 'mutagen sync list': only its word that there is no
// session means there is none. A session whose path happens to say so, or
// output it does not know, is taken as a session left.
func TestNoSessions(t *testing.T) {
	t.Parallel()

	const line = "--------------------------------------------------------------------------------\n"

	for out, want := range map[string]bool{
		line + "No synchronization sessions found\n" + line:                          true,
		"\n" + line + "  No synchronization sessions found  \n" + line + "\n":        true,
		line + "Name: codebox-mybox-0123abcd\nIdentifier: sync_x\n" + line:           false,
		line + "Name: s\nAlpha:\n\tURL: /No synchronization sessions found\n" + line: false,
		"":                                     false,
		"Error: unable to connect to daemon\n": false,
	} {
		if got := mutagen.NoSessionsForTest(out); got != want {
			t.Errorf("noSessions(%q) = %v, want %v", out, got, want)
		}
	}
}

// TestPrepare_WritesTheWrappers: the ssh and scp the daemon runs are scripts
// that run the real ones, as found on PATH, with codebox's ssh_config as the
// only config file and the keepalives ahead of mutagen's, and pass every
// argument on as it was. Paths with spaces and single quotes are quoted for
// the shell. Only their owner may change them.
func TestPrepare_WritesTheWrappers(t *testing.T) {
	_, tools := fakeTools(t)

	dataDir := filepath.Join(shortTempDir(t), "it's my data")
	d := newDaemon(t, dataDir)

	if d.Used() {
		t.Error("Used before anything was run")
	}

	if err := d.Prepare(); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	if !d.Used() {
		t.Error("not Used once prepared")
	}

	bin := filepath.Join(mutagen.Dir(dataDir), "bin")
	config := sshconfig.ConfigPath(dataDir)

	assertMode(t, bin, 0o700)

	for _, tool := range []string{"ssh", "scp"} {
		wrapper := filepath.Join(bin, tool)

		assertMode(t, wrapper, 0o700)

		want := "#!/bin/sh\n# Written by codebox, for the mutagen daemon of its data directory.\n" +
			`exec '` + strings.ReplaceAll(filepath.Join(tools, tool), "'", `'\''`) + `' -F '` +
			strings.ReplaceAll(config, "'", `'\''`) + `' -o ServerAliveCountMax=3 "$@"` + "\n"

		if got, _ := os.ReadFile(wrapper); string(got) != want {
			t.Errorf("%s = %q, want %q", wrapper, got, want)
		}

		out, err := exec.CommandContext(t.Context(), wrapper, "-oServerAliveCountMax=1", "it's", "a b", "").Output()
		if err != nil {
			t.Fatalf("running %s: %v", wrapper, err)
		}

		if got, want := strings.Split(string(out), "\n"), []string{
			"-F", config, "-o", "ServerAliveCountMax=3", "-oServerAliveCountMax=1", "it's", "a b", "", "",
		}; !slices.Equal(got, want) {
			t.Errorf("%s ran %s with %q, want %q", wrapper, tool, got, want)
		}
	}
}

func assertMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}

	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s has mode %04o, want %04o", path, got, want)
	}
}

// TestPrepare_RewritesAStaleWrapper: a wrapper that is not what it should be
// is written again -- one for an ssh that has moved, one whose mode was
// changed, or a symlink, which is replaced rather than written through --
// and one that is, is left alone.
func TestPrepare_RewritesAStaleWrapper(t *testing.T) {
	for name, tt := range map[string]struct {
		spoil   func(t *testing.T, wrapper string)
		rewrite bool
	}{
		"current": {spoil: func(*testing.T, string) {}},
		"another ssh": {
			spoil: func(t *testing.T, wrapper string) {
				t.Helper()

				// The ssh on PATH has moved since the wrapper was written.
				moved := filepath.Join(t.TempDir(), "moved")
				if err := os.Rename(filepath.Dir(os.Getenv("PATH")), moved); err != nil {
					t.Fatalf("moving the tools: %v", err)
				}

				t.Setenv("PATH", filepath.Join(moved, filepath.Base(os.Getenv("PATH"))))
			},
			rewrite: true,
		},
		"another mode": {
			spoil: func(t *testing.T, wrapper string) {
				t.Helper()

				if err := os.Chmod(wrapper, 0o755); err != nil {
					t.Fatalf("chmod: %v", err)
				}
			},
			rewrite: true,
		},
		"a symlink": {
			spoil: func(t *testing.T, wrapper string) {
				t.Helper()

				target := filepath.Join(t.TempDir(), "target")
				if err := os.WriteFile(target, []byte("someone else's\n"), 0o700); err != nil {
					t.Fatalf("writing: %v", err)
				}

				t.Cleanup(func() {
					if got, _ := os.ReadFile(target); string(got) != "someone else's\n" {
						t.Errorf("the symlink's target was written: %q", got)
					}
				})

				if err := os.Remove(wrapper); err != nil {
					t.Fatalf("removing: %v", err)
				}

				if err := os.Symlink(target, wrapper); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
			rewrite: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			fakeTools(t)

			dataDir := shortTempDir(t)

			if err := newDaemon(t, dataDir).Prepare(); err != nil {
				t.Fatalf("Prepare: %v", err)
			}

			wrapper := filepath.Join(mutagen.Dir(dataDir), "bin", "ssh")

			tt.spoil(t, wrapper)

			before, err := os.Lstat(wrapper)
			if err != nil {
				t.Fatalf("stat: %v", err)
			}

			if err := newDaemon(t, dataDir).Prepare(); err != nil {
				t.Fatalf("Prepare: %v", err)
			}

			after, err := os.Lstat(wrapper)
			if err != nil {
				t.Fatalf("stat: %v", err)
			}

			// A rewrite usually gives the file a new inode, but not always: a
			// symlink is removed before the new file is created, and a
			// filesystem such as ext4 can hand its freed inode number straight
			// to the new file. A change of file type is a rewrite too.
			rewritten := !os.SameFile(before, after) || before.Mode().Type() != after.Mode().Type()
			if rewritten != tt.rewrite {
				t.Errorf("rewritten = %v, want %v", rewritten, tt.rewrite)
			}

			assertMode(t, wrapper, 0o700)

			ssh, err := exec.LookPath("ssh")
			if err != nil {
				t.Fatalf("LookPath: %v", err)
			}

			if got, _ := os.ReadFile(wrapper); !strings.Contains(string(got), "exec '"+strings.ReplaceAll(ssh, "'", `'\''`)+"' ") {
				t.Errorf("wrapper = %q, want it to run %s", got, ssh)
			}
		})
	}
}

// TestPrepare_NeedsTheRealSSH: without an ssh on PATH, or with only the
// wrapper there -- which would run itself -- the daemon is not started.
func TestPrepare_NeedsTheRealSSH(t *testing.T) {
	calls, _ := fakeTools(t)

	dataDir := shortTempDir(t)

	t.Setenv("PATH", t.TempDir())

	if err := newDaemon(t, dataDir).ListSessions(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "ssh") {
		t.Errorf("ListSessions = %v, want ssh not found", err)
	}

	if got := calls(); len(got) != 0 {
		t.Errorf("mutagen ran %+v", got)
	}

	bin := filepath.Join(mutagen.Dir(dataDir), "bin")

	for _, tool := range []string{"ssh", "scp"} {
		if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatalf("writing: %v", err)
		}
	}

	t.Setenv("PATH", bin)

	if err := newDaemon(t, dataDir).Prepare(); err == nil || !strings.Contains(err.Error(), "out of PATH") {
		t.Errorf("Prepare = %v, want the wrapper on PATH refused", err)
	}
}

// TestCheckSocketPath: a Unix socket's path has at most 107 bytes on Linux,
// and 103 on macOS and the BSDs.
func TestCheckSocketPath(t *testing.T) {
	t.Parallel()

	// The socket is <dir>/daemon/daemon.sock, 19 bytes longer than dir.
	dir := func(socketLen int) string { return "/" + strings.Repeat("d", socketLen-20) }

	for goos, limit := range map[string]int{"linux": 107, "darwin": 103, "freebsd": 103} {
		if err := mutagen.CheckSocketPathOn(goos, dir(limit)); err != nil {
			t.Errorf("%s: a socket path of %d bytes was refused: %v", goos, limit, err)
		}

		err := mutagen.CheckSocketPathOn(goos, dir(limit+1))
		if err == nil || !strings.Contains(err.Error(), "--data-dir") {
			t.Errorf("%s: a socket path of %d bytes = %v, want it refused, suggesting --data-dir", goos, limit+1, err)
		}
	}
}

// TestDaemon_RefusesADataDirectoryTooLongForItsSocket: mutagen could not
// start the daemon, and would say only that it could not connect to it. The
// command fails before mutagen is run, saying what to do about it.
func TestDaemon_RefusesADataDirectoryTooLongForItsSocket(t *testing.T) {
	calls, _ := fakeTools(t)

	dataDir := filepath.Join(t.TempDir(), strings.Repeat("x", 120))

	err := newDaemon(t, dataDir).ListSessions(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "--data-dir") {
		t.Errorf("ListSessions = %v, want the data directory refused", err)
	}

	if got := calls(); len(got) != 0 {
		t.Errorf("mutagen ran %+v", got)
	}

	if _, err := os.Stat(mutagen.Dir(dataDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the daemon's directory was created (stat error %v)", err)
	}
}

// TestWrappers_RunOpenSSHWithCodeboxsConfigAndKeepalives runs the system's
// ssh and scp through the wrappers, with the options mutagen gives them:
// ssh reads codebox's ssh_config alone, and lets three keepalives go
// unanswered rather than mutagen's one -- and so does the ssh scp runs,
// which is passed both values in the same order.
func TestWrappers_RunOpenSSHWithCodeboxsConfigAndKeepalives(t *testing.T) {
	for _, tool := range []string{"ssh", "scp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}

	dataDir := filepath.Join(shortTempDir(t), "it's my data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(sshconfig.ConfigPath(dataDir), []byte("Host box\n    HostName 192.0.2.1\n"), 0o600); err != nil {
		t.Fatalf("writing ssh_config: %v", err)
	}

	if err := newDaemon(t, dataDir).Prepare(); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	bin := filepath.Join(mutagen.Dir(dataDir), "bin")
	mutagenOpts := []string{"-oConnectTimeout=5", "-oServerAliveInterval=10", "-oServerAliveCountMax=1"}

	config := sshG(t, filepath.Join(bin, "ssh"), append(mutagenOpts, "box")...)

	for keyword, want := range map[string]string{
		"hostname": "192.0.2.1", "serveralivecountmax": "3", "serveraliveinterval": "10", "connecttimeout": "5",
	} {
		if config[keyword] != want {
			t.Errorf("ssh -G through the wrapper: %s = %q, want %q", keyword, config[keyword], want)
		}
	}

	// scp runs the program -S names in place of ssh: one that records what
	// it was given, which is then given to 'ssh -G'.
	scratch := t.TempDir()
	recorded := filepath.Join(scratch, "args")
	recorder := filepath.Join(scratch, "recorder")

	if err := os.WriteFile(recorder, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+recorded+"'\nexit 1\n"), 0o700); err != nil {
		t.Fatalf("writing the recorder: %v", err)
	}

	file := filepath.Join(scratch, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("writing: %v", err)
	}

	scp := exec.CommandContext(t.Context(), filepath.Join(bin, "scp"),
		slices.Concat([]string{"-S", recorder, "-C"}, mutagenOpts, []string{file, "box:file"})...)
	scp.Env = []string{"HOME=" + t.TempDir()}

	if out, err := scp.CombinedOutput(); err == nil {
		t.Fatalf("scp succeeded with a recorder for ssh: %s", out)
	}

	data, err := os.ReadFile(recorded)
	if err != nil {
		t.Fatalf("scp did not run ssh: %v", err)
	}

	args := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")

	// ssh -G takes the arguments as they are, but for the "--" before the
	// destination, if there is one.
	if end := slices.Index(args, "--"); end >= 0 {
		args = slices.Delete(args, end, end+1)
	}

	if !slices.Contains(args, "box") {
		t.Fatalf("scp ran ssh with %q, which does not name the box", args)
	}

	config = sshG(t, "ssh", args...)

	if config["hostname"] != "192.0.2.1" || config["serveralivecountmax"] != "3" {
		t.Errorf("scp ran ssh with %q: hostname %q, serveralivecountmax %q; want 192.0.2.1 and 3",
			args, config["hostname"], config["serveralivecountmax"])
	}
}

// sshG returns the configuration program, an ssh, applies with args, as
// 'ssh -G' prints it.
func sshG(t *testing.T, program string, args ...string) map[string]string {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), program, append([]string{"-G"}, args...)...)
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH")}

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s -G %q: %v", program, args, err)
	}

	config := map[string]string{}

	for line := range strings.Lines(string(out)) {
		if keyword, value, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			config[keyword] = value
		}
	}

	return config
}
