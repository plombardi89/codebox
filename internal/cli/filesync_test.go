package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// mutagenCall is one run of the fake mutagen: the daemon it was pointed at,
// where the ssh and scp it was to run are, and its arguments.
type mutagenCall struct {
	dataDir, sshPath, args string
}

// fakeMutagen puts a mutagen stand-in on PATH that accepts every command and
// prints its arguments -- but for the list of every session -- and records
// each run, which the returned function reads. The ssh and scp that file sync's wrappers run are there too.
func fakeMutagen(t *testing.T) func() []mutagenCall {
	t.Helper()

	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "log")
	script := "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$MUTAGEN_DATA_DIRECTORY\" \"$MUTAGEN_SSH_PATH\" \"$*\" >> '" + log + "'\n" +
		// Every session, as codebox asks for when it has ended a box's:
		// none, unless FAKE_MUTAGEN_SESSIONS is set.
		"if [ \"$*\" = 'sync list' ]; then\n" +
		"  if [ -n \"$FAKE_MUTAGEN_SESSIONS\" ]; then printf -- '-----\\nName: s\\n-----\\n'\n" +
		"  else printf -- '-----\\nNo synchronization sessions found\\n-----\\n'; fi\n  exit 0\nfi\n" +
		"echo \"mutagen $*\"\n"

	if err := os.WriteFile(filepath.Join(bin, "mutagen"), []byte(script), 0o700); err != nil {
		t.Fatalf("writing fake mutagen: %v", err)
	}

	fakeSSHTools(t, bin)
	t.Setenv("PATH", bin)

	return func() []mutagenCall {
		t.Helper()

		data, err := os.ReadFile(log)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			t.Fatalf("reading the fake mutagen's log: %v", err)
		}

		var calls []mutagenCall

		for line := range strings.Lines(string(data)) {
			fields := strings.SplitN(strings.TrimSuffix(line, "\n"), "|", 3)
			calls = append(calls, mutagenCall{dataDir: fields[0], sshPath: fields[1], args: fields[2]})
		}

		return calls
	}
}

// fakeSSHTools puts an ssh and an scp in bin, for the wrappers file sync
// writes to find: they are never run.
func fakeSSHTools(t *testing.T, bin string) {
	t.Helper()

	for _, tool := range []string{"ssh", "scp"} {
		if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nexit 255\n"), 0o700); err != nil {
			t.Fatalf("writing fake %s: %v", tool, err)
		}
	}
}

// TestFileSync_ConfirmationsEndInANewline: each session command confirms
// what it did on a line of its own.
func TestFileSync_ConfirmationsEndInANewline(t *testing.T) {
	for sub, want := range map[string]string{
		"stop":   "Stopped sync sessions for mybox.\n",
		"pause":  "Paused sync sessions for mybox.\n",
		"resume": "Resumed sync sessions for mybox.\n",
	} {
		t.Run(sub, func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.addBox("mybox", provider.StatusUp)
			fakeMutagen(t)

			if err := env.run("filesync", sub, "mybox"); err != nil {
				t.Fatalf("filesync %s: %v", sub, err)
			}

			if got := env.out.String(); got != want {
				t.Errorf("output = %q, want only %q", got, want)
			}
		})
	}
}

// TestFileSyncStatus_IsAnAliasOfLs: both list the box's sessions, with
// mutagen's own output.
func TestFileSyncStatus_IsAnAliasOfLs(t *testing.T) {
	for _, sub := range []string{"ls", "status"} {
		env := newTestEnv(t)
		env.provider.addBox("mybox", provider.StatusUp)
		fakeMutagen(t)

		if err := env.run("filesync", sub, "mybox"); err != nil {
			t.Fatalf("filesync %s: %v", sub, err)
		}

		want := "mutagen sync list --label-selector codebox-box=mybox\n"
		if got := env.out.String(); got != want {
			t.Errorf("filesync %s output = %q, want %q", sub, got, want)
		}
	}
}

// mutagenDir is where the mutagen daemon of env's data directory keeps its
// data.
func mutagenDir(env *testEnv) string {
	return mutagen.Dir(env.dataDir)
}

// saveSession leaves a session on disk, as Mutagen does even when its daemon
// is stopped. Only Mutagen needs to understand the file's contents.
func saveSession(t *testing.T, env *testEnv) {
	t.Helper()

	dir := filepath.Join(mutagenDir(env), "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "sync_test"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestFileSync_SessionsAreTheBoxsOwn covers two data directories, each with
// a box called mybox: each one's commands go to its own mutagen daemon,
// which has only its own boxes' sessions, so 'stop' in one does not end the
// other's sync.
func TestFileSync_SessionsAreTheBoxsOwn(t *testing.T) {
	envs := []*testEnv{newTestEnv(t), newTestEnv(t)}

	for _, env := range envs {
		env.provider.addBox("mybox", provider.StatusUp)
	}

	calls := fakeMutagen(t)

	for i, env := range envs {
		for _, sub := range []string{"stop", "pause", "resume", "ls"} {
			before := len(calls())

			if err := env.run("filesync", sub, "mybox"); err != nil {
				t.Fatalf("filesync %s: %v", sub, err)
			}

			for _, c := range calls()[before:] {
				if c.dataDir != mutagenDir(env) {
					t.Errorf("filesync %s in data directory %d ran %+v, want it pointed at %s", sub, i, c, mutagenDir(env))
				}
			}
		}
	}
}

// TestFileSyncLs_WithoutANameListsThisDataDirectorysBoxes: the sessions of
// every box here, which are all the data directory's daemon has, and no other
// data directory's.
func TestFileSyncLs_WithoutANameListsThisDataDirectorysBoxes(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusUp)

	calls := fakeMutagen(t)

	if err := env.run("filesync", "ls"); err != nil {
		t.Fatalf("filesync ls: %v", err)
	}

	if want := "mutagen sync list --label-selector codebox=true\n"; env.out.String() != want {
		t.Errorf("output = %q, want %q", env.out, want)
	}

	if got := calls(); len(got) != 1 || got[0].dataDir != mutagenDir(env) {
		t.Errorf("mutagen ran %+v, want once, pointed at %s", got, mutagenDir(env))
	}
}

// TestFileSyncStart_ConnectsThroughTheMachinesAlias: sessions reach the box
// through the node alias of its machine on the tailnet, which no other
// machine has, pointed at where the machine can be reached now: a session
// that outlives the machine reaches no box, rather than the machine that
// replaced it.
func TestFileSyncStart_ConnectsThroughTheMachinesAlias(t *testing.T) {
	env := newTestEnv(t)
	env.onTailnet()

	calls := fakeMutagen(t)
	local := t.TempDir()

	if err := env.run("filesync", "start", "mybox", local+":/home/dev/project"); err != nil {
		t.Fatalf("filesync start: %v", err)
	}

	if env.out.String() != "Started 1 sync session for mybox.\n" || !strings.Contains(env.errOut.String(), local+" -> /home/dev/project") {
		t.Errorf("unexpected sync result %q or progress %q", env.out, env.errOut)
	}

	got := calls()
	for _, want := range []string{"--label codebox-box=mybox", testAlias + ":/home/dev/project"} {
		if len(got) != 1 || !strings.Contains(got[0].args, want) {
			t.Errorf("mutagen calls = %v, want %q", got, want)
		}
	}

	config, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
	if err != nil {
		t.Fatalf("reading ssh_config: %v", err)
	}

	for _, want := range []string{"Host codebox-mybox " + testAlias + "\n", "HostName " + tailnetName} {
		if !strings.Contains(string(config), want) {
			t.Errorf("ssh_config = %q, want %q", config, want)
		}
	}
}

func TestFileSyncStart_MultipleSessions(t *testing.T) {
	env := newTestEnv(t)
	env.onTailnet()
	fakeMutagen(t)

	// Mutagen redraws startup on stderr, and session progress on stdout,
	// even if both are pipes. A warning after startup must still be shown.
	script := `#!/bin/sh
printf '\rAttempting to start Mutagen daemon...    \r    \r\rStarted Mutagen daemon in background (terminate with "mutagen daemon stop")    \nWarning: slow connection\n' >&2
printf '\rCreating session...\rmutagen %s\n' "$*"
`
	if err := os.WriteFile(filepath.Join(os.Getenv("PATH"), "mutagen"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, verbose := range []bool{false, true} {
		args := []string{"filesync", "start", "mybox", "one two:/home/dev/a", "three:/home/dev/b"}
		if verbose {
			args = append(args, "--verbose")
		}

		if err := env.run(args...); err != nil {
			t.Fatal(err)
		}

		if got := env.out.String(); got != "Started 2 sync sessions for mybox.\n" {
			t.Errorf("unexpected result %q", got)
		}

		progress := env.errOut.String()
		if strings.Contains(progress, "Started Mutagen daemon") != verbose || strings.Contains(progress, "Attempting to start") != verbose ||
			!strings.Contains(progress, "Warning: slow connection") {
			t.Errorf("unexpected daemon diagnostics: %q", progress)
		}

		if strings.Contains(progress, "mutagen sync create") != verbose || !strings.Contains(progress, "Starting sync 2 of 2") ||
			!strings.Contains(progress, "one two") || strings.ContainsAny(progress, "\r\x1b") {
			t.Errorf("unexpected progress: %q", progress)
		}
	}
}

func TestFileSyncStart_PartialFailure(t *testing.T) {
	env := newTestEnv(t)
	env.onTailnet()
	fakeMutagen(t)

	// The first session starts, and Mutagen rejects the second path.
	script := "#!/bin/sh\necho progress\ncase \"$*\" in *:/bad) echo 'invalid path' >&2; exit 1;; esac\n"
	if err := os.WriteFile(filepath.Join(os.Getenv("PATH"), "mutagen"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	err := env.run("filesync", "start", "mybox", "first:/good", "second:/bad")
	if err == nil || !strings.Contains(err.Error(), "second:/bad") || env.out.Len() != 0 {
		t.Fatalf("unexpected error %v or result %q", err, env.out)
	}

	if got := env.errOut.String(); !strings.Contains(got, "invalid path") || !strings.Contains(got, "codebox filesync stop mybox") {
		t.Errorf("missing diagnostic or recovery command: %q", got)
	}
}

// TestFileSyncStart_RefusesABoxNotOnTheTailnet: a session is created only
// for a box whose machine is on the tailnet now; none is, and nothing is
// written, for one that is not.
func TestFileSyncStart_RefusesABoxNotOnTheTailnet(t *testing.T) {
	env := newTestEnv(t)
	calls := fakeMutagen(t)

	err := env.run("filesync", "start", "mybox", t.TempDir()+":/home/dev/project")
	if !errors.Is(err, tailnet.ErrPeerNotOnline) {
		t.Fatalf("filesync start: error = %v, want ErrPeerNotOnline", err)
	}

	if _, err := os.Stat(sshconfig.ConfigPath(env.dataDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ssh_config was written (stat error %v)", err)
	}

	if env.out.Len() != 0 || len(calls()) != 0 {
		t.Errorf("output = %q, want no session created", env.out)
	}
}

// TestFileSync_EveryMutagenCommandGoesToTheDataDirectorysDaemon: every
// mutagen command codebox runs -- the file sync commands', and those 'down'
// and 'rm' end a box's sessions with -- is pointed at the data directory's
// own daemon, and has it run the ssh and scp codebox wrote there.
func TestFileSync_EveryMutagenCommandGoesToTheDataDirectorysDaemon(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusUp)
	env.onTailnet()

	calls := fakeMutagen(t)

	for _, args := range [][]string{
		{"filesync", "start", "mybox", t.TempDir() + ":/home/dev/project"},
		{"filesync", "ls"},
		{"filesync", "ls", "mybox"},
		{"filesync", "pause", "mybox"},
		{"filesync", "resume", "mybox"},
		{"filesync", "stop", "mybox"},
		{"down", "mybox"},
		{"rm", "mybox", "--yes"},
	} {
		if args[0] != "filesync" {
			saveSession(t, env)
		}

		before := len(calls())

		if err := env.run(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}

		if len(calls()) == before {
			t.Errorf("%v ran no mutagen command", args)
		}
	}

	for _, c := range calls() {
		if c.dataDir != mutagenDir(env) || c.sshPath != filepath.Join(mutagenDir(env), "bin") {
			t.Errorf("mutagen ran %+v, want it pointed at %s and its bin", c, mutagenDir(env))
		}
	}

	for _, tool := range []string{"ssh", "scp"} {
		if info, err := os.Stat(filepath.Join(mutagenDir(env), "bin", tool)); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("the %s wrapper: (%v, %v), want it written, 0700", tool, info, err)
		}
	}
}

// TestDownAndRm_RunMutagenOnlyOnceFileSyncWasUsed: until file sync has been
// used from the data directory there is no session to end, and 'down' and
// 'rm' start no mutagen daemon for nothing.
func TestDownAndRm_RunMutagenOnlyOnceFileSyncWasUsed(t *testing.T) {
	for _, args := range [][]string{{"down", "mybox"}, {"rm", "mybox", "--yes"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.addBox("mybox", provider.StatusUp)

			calls := fakeMutagen(t)

			if err := env.run(args...); err != nil {
				t.Fatalf("%v: %v", args, err)
			}

			if got := calls(); len(got) != 0 {
				t.Errorf("%v ran mutagen: %+v", args, got)
			}

			if _, err := os.Stat(mutagenDir(env)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%v created %s (stat error %v)", args, mutagenDir(env), err)
			}
		})
	}
}

// TestDownAndRm_AfterFileSync checks implicit cleanup after the last session
// was stopped and when the session store cannot be inspected.
func TestDownAndRm_AfterFileSync(t *testing.T) {
	for _, args := range [][]string{{"down", "mybox"}, {"rm", "mybox", "--yes"}} {
		for _, state := range []string{"empty", "unreadable"} {
			t.Run(args[0]+"/"+state, func(t *testing.T) {
				env := newTestEnv(t)
				env.provider.addBox("mybox", provider.StatusUp)

				calls := fakeMutagen(t)

				if err := env.run("filesync", "stop", "mybox"); err != nil {
					t.Fatal(err)
				}

				dir := filepath.Join(mutagenDir(env), "sessions")
				if state == "empty" {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(dir, nil, 0o600); err != nil {
					t.Fatal(err)
				}

				before := len(calls())

				if err := env.run(args...); err != nil {
					t.Fatal(err)
				}

				reported := strings.Contains(env.errOut.String(), "Stopping file sync")
				if strings.Contains(env.out.String(), "mutagen") || reported != (state == "unreadable") {
					t.Errorf("unexpected sync output: stdout %q, stderr %q", env.out, env.errOut)
				}

				got := calls()[before:]
				if state == "empty" && len(got) != 0 {
					t.Errorf("started Mutagen after the last session stopped: %+v", got)
				}

				if state == "unreadable" && (len(got) == 0 || got[0].args != "sync terminate --label-selector codebox-box=mybox") {
					t.Errorf("expected best-effort cleanup, got %+v", got)
				}
			})
		}
	}
}

// TestFileSync_RefusesADataDirectoryTooLongForTheDaemon: the daemon could not
// listen on its socket, in the data directory, and mutagen would say only
// that it could not connect to it. Nothing is done, and the error says why.
func TestFileSync_RefusesADataDirectoryTooLongForTheDaemon(t *testing.T) {
	for _, args := range [][]string{
		{"filesync", "start", "mybox", "/tmp:/home/dev/project"},
		{"filesync", "ls", "mybox"},
		{"filesync", "stop", "mybox"},
	} {
		t.Run(strings.Join(args[:2], " "), func(t *testing.T) {
			env := newTestEnv(t)
			env.dataDir = filepath.Join(env.dataDir, strings.Repeat("x", 120))
			env.provider.addBox("mybox", provider.StatusUp)
			env.onTailnet()

			calls := fakeMutagen(t)

			if err := env.run(args...); err == nil || !strings.Contains(err.Error(), "--data-dir") {
				t.Errorf("%v: error = %v, want the data directory refused", args, err)
			}

			if got := calls(); len(got) != 0 {
				t.Errorf("mutagen ran %+v", got)
			}

			if _, err := os.Stat(sshconfig.ConfigPath(env.dataDir)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the box's ssh_config entry was written (stat error %v)", err)
			}
		})
	}
}

// TestFileSync_StopsTheDaemonAfterTheLastSession: once 'filesync stop',
// 'down' or 'rm' has ended a box's sessions, the data directory's daemon is
// stopped if it has none left, and left running if it has.
func TestFileSync_StopsTheDaemonAfterTheLastSession(t *testing.T) {
	for _, args := range [][]string{{"filesync", "stop", "mybox"}, {"down", "mybox"}, {"rm", "mybox", "--yes"}} {
		for _, sessionsLeft := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, sessions left %v", strings.Join(args, " "), sessionsLeft), func(t *testing.T) {
				env := newTestEnv(t)
				env.provider.addBox("mybox", provider.StatusUp)

				calls := fakeMutagen(t)

				if sessionsLeft {
					t.Setenv("FAKE_MUTAGEN_SESSIONS", "1")
				}

				saveSession(t, env)

				before := len(calls())

				if err := env.run(args...); err != nil {
					t.Fatalf("%v: %v", args, err)
				}

				var ran []string
				for _, c := range calls()[before:] {
					ran = append(ran, c.args)
				}

				want := []string{"sync terminate --label-selector codebox-box=mybox", "sync list", "daemon stop"}
				if sessionsLeft {
					want = want[:2]
				}

				if !slices.Equal(ran, want) {
					t.Errorf("%v ran mutagen with %q, want %q", args, ran, want)
				}
			})
		}
	}
}

// TestCommands_LeaveTheUsersSSHConfigAlone: 'up', 'filesync start' and 'ssh'
// reach a box through codebox's own ssh_config, and leave ~/.ssh/config as
// it was -- absent, or the user's -- with no backup or lock beside it. Only
// 'ssh --user-ssh-config' writes it.
func TestCommands_LeaveTheUsersSSHConfigAlone(t *testing.T) {
	for _, args := range [][]string{
		{"up", "mybox", "--wait", "5s"},
		{"filesync", "start", "mybox", "/tmp:/home/dev/project"},
		{"ssh", "mybox"},
		{"ssh", "mybox", "--manual"},
		{"opencode", "mybox"},
	} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, existing %v", strings.Join(args, " "), existing), func(t *testing.T) {
				env := newTestEnv(t)
				env.provider.addBox("mybox", provider.StatusUp)
				env.readyBox(t, "mybox", testNode)

				// The mutagen's PATH has an ssh for 'codebox ssh' to find.
				stubExecSSH(t, func([]string) {})
				fakeMutagen(t)
				fakeOpenCode(t, os.Getenv("PATH"))

				sshDir := filepath.Join(env.home, ".ssh")

				const original = "Host prod\n    HostName prod.example.com\n"

				if existing {
					if err := os.MkdirAll(sshDir, 0o700); err != nil {
						t.Fatalf("mkdir: %v", err)
					}

					if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(original), 0o600); err != nil {
						t.Fatalf("writing ~/.ssh/config: %v", err)
					}
				}

				// The tunnel's ssh is the fake, which fails; nothing else
				// about 'opencode' matters here.
				if err := env.run(args...); err != nil && args[0] != "opencode" {
					t.Fatalf("%v: %v", args, err)
				}

				entries, err := os.ReadDir(sshDir)

				switch {
				case !existing && !errors.Is(err, os.ErrNotExist):
					t.Errorf("~/.ssh holds %v (error %v), want it not created", entries, err)

				case existing && (len(entries) != 1 || entries[0].Name() != "config"):
					t.Errorf("~/.ssh holds %v (error %v), want only the user's config", entries, err)

				case existing:
					if got, _ := os.ReadFile(filepath.Join(sshDir, "config")); string(got) != original {
						t.Errorf("~/.ssh/config = %q, want it as it was: %q", got, original)
					}
				}
			})
		}
	}
}
