package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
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

// keyIDOf returns the ID of a box's key pair.
func keyIDOf(t *testing.T, env *testEnv, name string) string {
	t.Helper()

	pub, err := sshkey.ReadPublicKey(datadir.SSHDir(env.dataDir, name))
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	id, err := provider.KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	return id
}

// TestFileSync_ConfirmationsEndInANewline: each session command confirms
// what it did on a line of its own.
func TestFileSync_ConfirmationsEndInANewline(t *testing.T) {
	for sub, want := range map[string]string{
		"stop":   "Stopped sync sessions for mybox\n",
		"pause":  "Paused sync sessions for mybox\n",
		"resume": "Resumed sync sessions for mybox\n",
	} {
		t.Run(sub, func(t *testing.T) {
			env := newTestEnv(t)
			writeExistingBox(t, env, tailnetBox(state.StatusUp))
			fakeMutagen(t)

			if err := env.run("filesync", sub, "mybox"); err != nil {
				t.Fatalf("filesync %s: %v", sub, err)
			}

			if got := env.out.String(); !strings.HasSuffix(got, want) {
				t.Errorf("output = %q, want it to end with %q", got, want)
			}
		})
	}
}

// TestFileSyncStatus_IsAnAliasOfLs: both list the box's sessions, with
// mutagen's own output.
func TestFileSyncStatus_IsAnAliasOfLs(t *testing.T) {
	for _, sub := range []string{"ls", "status"} {
		env := newTestEnv(t)
		writeExistingBox(t, env, tailnetBox(state.StatusUp))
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

// TestFileSync_SessionsAreTheBoxsOwn covers two data directories, each with
// a box called mybox: each one's commands go to its own mutagen daemon,
// which has only its own boxes' sessions, so 'stop' in one does not end the
// other's sync.
func TestFileSync_SessionsAreTheBoxsOwn(t *testing.T) {
	envs := []*testEnv{newTestEnv(t), newTestEnv(t)}

	for _, env := range envs {
		writeExistingBox(t, env, tailnetBox(state.StatusUp))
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
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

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

// TestFileSyncLs_WithNoBoxes runs no mutagen command: there is nothing of
// this data directory's to list.
func TestFileSyncLs_WithNoBoxes(t *testing.T) {
	env := newTestEnv(t)
	fakeMutagen(t)

	if err := env.run("filesync", "ls"); err != nil {
		t.Fatalf("filesync ls: %v", err)
	}

	if env.out.Len() != 0 || !strings.Contains(env.errOut.String(), "No codeboxes") {
		t.Errorf("stdout = %q, stderr = %q; want only a note that there are no boxes", env.out, env.errOut)
	}
}

// TestFileSyncStart_ConnectsThroughTheBoxsOwnAlias: sessions reach the box
// through an alias carrying its key, which no other box shares, pointed at
// where the box can be reached now -- a tailnet box may have been renamed
// since its address was recorded.
func TestFileSyncStart_ConnectsThroughTheBoxsOwnAlias(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	pin(t, env, newHostKey(t).PublicKey())
	fakeMutagen(t)

	stubTailnet(t, func(context.Context, string) (string, error) { return "codebox-mybox-1.tail.ts.net", nil })

	id := keyIDOf(t, env, "mybox")
	local := t.TempDir()

	if err := env.run("filesync", "start", "mybox", local+":/home/dev/project"); err != nil {
		t.Fatalf("filesync start: %v", err)
	}

	for _, want := range []string{"--label codebox-box=mybox", "codebox-mybox." + id + ":/home/dev/project"} {
		if !strings.Contains(env.out.String(), want) {
			t.Errorf("output = %q, want %q", env.out, want)
		}
	}

	config, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
	if err != nil {
		t.Fatalf("reading ssh_config: %v", err)
	}

	for _, want := range []string{"Host codebox-mybox codebox-mybox." + id + "\n", "HostName codebox-mybox-1.tail.ts.net"} {
		if !strings.Contains(string(config), want) {
			t.Errorf("ssh_config = %q, want %q", config, want)
		}
	}
}

// TestFileSyncStart_LeavesABoxRebuiltMeanwhile: the box is looked up, and its
// host key pinned, without its lock, which is taken only to write its SSH
// config entry. A box rebuilt in between is not pointed at what was found.
func TestFileSyncStart_LeavesABoxRebuiltMeanwhile(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	pin(t, env, newHostKey(t).PublicKey())
	fakeMutagen(t)

	stubTailnet(t, func(context.Context, string) (string, error) {
		st := loadState(t, env, "mybox")
		st.VMID = "vm-2"
		env.writeBox(t, st)

		return "codebox-mybox-1.tail.ts.net", nil
	})

	err := env.run("filesync", "start", "mybox", t.TempDir()+":/home/dev/project")
	if err == nil || !strings.Contains(err.Error(), "rebuilt") {
		t.Fatalf("filesync start: error = %v, want the rebuilt box refused", err)
	}

	if config, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); strings.Contains(string(config), "Host ") {
		t.Errorf("ssh_config = %q, written for a box rebuilt meanwhile", config)
	}

	if strings.Contains(env.out.String(), "mutagen sync create") {
		t.Errorf("output = %q, want no session created", env.out)
	}
}

// TestFileSync_EveryMutagenCommandGoesToTheDataDirectorysDaemon: every
// mutagen command codebox runs -- the file sync commands', and those 'down'
// and 'rm' end a box's sessions with -- is pointed at the data directory's
// own daemon, and has it run the ssh and scp codebox wrote there.
func TestFileSync_EveryMutagenCommandGoesToTheDataDirectorysDaemon(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	pin(t, env, newHostKey(t).PublicKey())
	stubTailnet(t, func(context.Context, string) (string, error) { return tailnetName, nil })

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
	for _, args := range [][]string{{"down", "mybox"}, {"rm", "mybox", "--yes"}, {"rm", "mybox", "--forget", "--yes"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			env := newTestEnv(t)
			writeExistingBox(t, env, tailnetBox(state.StatusUp))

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
			writeExistingBox(t, env, tailnetBox(state.StatusUp))
			pin(t, env, newHostKey(t).PublicKey())
			stubTailnet(t, func(context.Context, string) (string, error) { return tailnetName, nil })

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
				writeExistingBox(t, env, tailnetBox(state.StatusUp))

				calls := fakeMutagen(t)

				if sessionsLeft {
					t.Setenv("FAKE_MUTAGEN_SESSIONS", "1")
				}

				// File sync has been used here.
				if err := env.run("filesync", "ls"); err != nil {
					t.Fatalf("filesync ls: %v", err)
				}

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
				fastPolling(t)
				reachAt127(t)

				env := newTestEnv(t)
				newProbeBox(t, env)

				// The mutagen's PATH has an ssh for 'codebox ssh' to find.
				stubExecSSH(t, func([]string) {})
				fakeMutagen(t)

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
