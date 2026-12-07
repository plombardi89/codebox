package cli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

// TestSSH_RunsSSHWithCodeboxsOwnConfig: ssh reads codebox's ssh_config
// alone, with -F, and is told on the command line where to find the box --
// its public address with --public. The box's entry is pointed at where it
// is reached over the tailnet first, and nothing is written in ~/.ssh. None
// of the entry's other options is repeated on the command line: the entry is
// the one place they are set. --manual prints the same command.
func TestSSH_RunsSSHWithCodeboxsOwnConfig(t *testing.T) {
	for name, tt := range map[string]struct {
		args      []string
		wantHost  string
		wantEntry string
	}{
		"ssh":                   {args: []string{"ssh", "mybox"}, wantHost: tailnetName, wantEntry: tailnetName},
		"ssh --public":          {args: []string{"ssh", "mybox", "--public"}, wantHost: "192.0.2.1", wantEntry: "codebox-mybox"},
		"ssh --manual":          {args: []string{"ssh", "mybox", "--manual"}, wantHost: tailnetName, wantEntry: tailnetName},
		"ssh --manual --public": {args: []string{"ssh", "mybox", "--manual", "--public"}, wantHost: "192.0.2.1", wantEntry: "codebox-mybox"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			writeExistingBox(t, env, tailnetBox(state.StatusUp))
			pin(t, env, newHostKey(t).PublicKey())
			stubTailnet(t, func(context.Context, string) (string, error) { return tailnetName, nil })

			var ran []string

			stubExecSSH(t, func(args []string) { ran = args })

			if err := env.run(tt.args...); err != nil {
				t.Fatalf("%v: %v", tt.args, err)
			}

			want := []string{
				"ssh", "-F", sshconfig.ConfigPath(env.dataDir), "-o", "HostName=" + tt.wantHost, "codebox-mybox",
			}

			if slices.Contains(tt.args, "--manual") {
				if got := env.out.String(); got != shellJoin(want)+"\n" || ran != nil {
					t.Errorf("printed %q and ran %q, want only %q printed", got, ran, shellJoin(want))
				}
			} else if !slices.Equal(ran, want) {
				t.Errorf("ran %q, want %q", ran, want)
			}

			entry, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
			if err != nil {
				t.Fatalf("reading ssh_config: %v", err)
			}

			for _, want := range []string{
				"Host codebox-mybox codebox-mybox." + keyIDOf(t, env, "mybox") + "\n",
				"HostName " + tt.wantEntry + "\n",
				"StrictHostKeyChecking yes\n",
			} {
				if !strings.Contains(string(entry), want) {
					t.Errorf("ssh_config = %q, want %q", entry, want)
				}
			}

			if _, err := os.Stat(filepath.Join(env.home, ".ssh")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("~/.ssh was created (stat error %v)", err)
			}
		})
	}
}

// tailnetName is where tests find mybox on the tailnet.
const tailnetName = "codebox-mybox-1.tail.ts.net"

// TestSSH_LeavesABoxRebuiltMeanwhile: the box is looked up, and its host key
// pinned, without its lock, which is taken only to point its entry at where
// it was found. A box rebuilt in between is not pointed at what was found,
// and ssh is not run.
func TestSSH_LeavesABoxRebuiltMeanwhile(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	pin(t, env, newHostKey(t).PublicKey())

	stubTailnet(t, func(context.Context, string) (string, error) {
		st := loadState(t, env, "mybox")
		st.VMID = "vm-2"
		env.writeBox(t, st)

		return tailnetName, nil
	})

	ran := false

	stubExecSSH(t, func([]string) { ran = true })

	if err := env.run("ssh", "mybox"); err == nil || !strings.Contains(err.Error(), "rebuilt") {
		t.Fatalf("ssh: error = %v, want the rebuilt box refused", err)
	}

	if ran {
		t.Error("ssh was run")
	}

	if config, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); strings.Contains(string(config), "Host ") {
		t.Errorf("ssh_config = %q, written for a box rebuilt meanwhile", config)
	}
}

// TestSSH_RefusesADataDirectorySSHWouldMisread: ssh expands %-tokens in the
// paths in its config file, so a data directory with one is refused --
// before any wait, and with nothing run.
func TestSSH_RefusesADataDirectorySSHWouldMisread(t *testing.T) {
	for _, args := range [][]string{
		{"ssh", "mybox", "--wait", "1h"},
		{"ssh", "mybox", "--manual"},
		{"opencode", "mybox", "--wait", "1h"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			reachAt127(t)

			env := newTestEnv(t)
			env.dataDir = filepath.Join(t.TempDir(), "pct%d")
			writeExistingBox(t, env, tailnetBox(state.StatusUp))

			ran := false

			stubExecSSH(t, func([]string) { ran = true })

			start := time.Now()

			if err := env.run(append(args, "--timeout", "1m")...); err == nil || !strings.Contains(err.Error(), `"%"`) {
				t.Errorf("%v: error = %v, want the data directory refused", args, err)
			}

			if time.Since(start) > 30*time.Second {
				t.Error("the data directory was refused only after a wait")
			}

			if ran || env.out.Len() != 0 {
				t.Errorf("ran ssh = %v, printed %q; want neither", ran, env.out)
			}
		})
	}
}

// TestShellJoin quotes what a POSIX shell would otherwise interpret, so a
// printed command runs as printed.
func TestShellJoin(t *testing.T) {
	args := []string{"ssh", "-o", `UserKnownHostsFile="/a b/known_hosts"`, "it's", "", "dev@host", "-p", "2222"}

	want := `ssh -o 'UserKnownHostsFile="/a b/known_hosts"' 'it'\''s' '' dev@host -p 2222`
	if got := shellJoin(args); got != want {
		t.Errorf("shellJoin = %s, want %s", got, want)
	}

	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh to check the quoting with")
	}

	// The shell splits it back into the same arguments.
	out, err := exec.CommandContext(context.Background(), "/bin/sh", "-c", `printf '%s\n' `+shellJoin(args)).Output()
	if err != nil {
		t.Fatalf("sh: %v", err)
	}

	if got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n"); !slices.Equal(got, args) {
		t.Errorf("sh read %q, want %q", got, args)
	}
}

// TestOpenSSH_ConnectsOnlyToThePinnedKey runs the system's ssh, as 'codebox
// ssh', the OpenCode tunnel and file sync run it, against test servers. With
// no key pinned for the box it refuses the box, and records nothing: codebox
// pins the key before running ssh, and is the only writer of the box's
// known_hosts file. Once codebox has pinned the key, ssh connects to the box
// and refuses another key. The data directory's path has a space and a
// quote, which the options must carry.
//
// ssh reads only codebox's ssh_config, given with -F, and has no agent, so
// nothing of the developer's configuration applies, and it reads only the
// test's known_hosts file.
func TestOpenSSH_ConnectsOnlyToThePinnedKey(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}

	t.Setenv("HOME", t.TempDir())

	isolated := []string{"-o", "BatchMode=yes", "-o", "IdentityAgent=none", "-o", "ConnectTimeout=10"}

	// Each returns the command that runs ssh, but for the remote command, to
	// reach the box at port.
	for name, connect := range map[string]func(t *testing.T, dataDir string, port int) []string{
		"codebox ssh": func(t *testing.T, dataDir string, port int) []string {
			t.Helper()

			target, err := boxSSHTarget(t.Context(), dataDir, sshconfig.ConfigPath(dataDir), saveTestBox(t, dataDir, port),
				"127.0.0.1", false, discardLog())
			if err != nil {
				t.Fatalf("boxSSHTarget: %v", err)
			}

			return slices.Concat([]string{sshPath}, target.args(isolated...))
		},
		"ssh_config entry, by the internal alias": func(t *testing.T, dataDir string, port int) []string {
			t.Helper()

			_, keyID, err := boxKey(dataDir, "mybox")
			if err != nil {
				t.Fatalf("reading key ID: %v", err)
			}

			if err := sshconfig.WriteBoxEntry(dataDir, "mybox", keyID, "127.0.0.1", port); err != nil {
				t.Fatalf("WriteBoxEntry: %v", err)
			}

			return slices.Concat([]string{sshPath, "-F", sshconfig.ConfigPath(dataDir)}, isolated,
				[]string{sshconfig.InternalAlias("mybox", keyID)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			dataDir := filepath.Join(t.TempDir(), "it's my data")
			sshDir := datadir.SSHDir(dataDir, "mybox")
			knownHosts := hostkey.Path(sshDir)

			if err := sshkey.Generate(sshDir, discardLog()); err != nil {
				t.Fatalf("generating keys: %v", err)
			}

			boxKey := newHostKey(t)
			box := startSSHServerWithHostKey(t, sshDir, boxKey)
			impostor := startSSHServer(t, sshDir)

			// run runs 'true' on srv over ssh, and returns what ssh said
			// with its error.
			run := func(srv *testSSHServer) (string, error) {
				t.Helper()

				args := append(connect(t, dataDir, srv.port), "true")

				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()

				cmd := exec.CommandContext(ctx, args[0], args[1:]...)
				cmd.Env = []string{"HOME=" + t.TempDir()}

				out, err := cmd.CombinedOutput()

				return string(out), err
			}

			// Nothing pinned: ssh refuses the box, and pins nothing.
			if out, err := run(box); err == nil || !strings.Contains(out, "Host key verification failed") {
				t.Errorf("with nothing pinned, ssh to the box = %v: %s; want it refused", err, out)
			}

			if _, err := os.Stat(knownHosts); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("ssh wrote %s (stat error %v), which only codebox writes", knownHosts, err)
			}

			// codebox pins the box's key, as it does before running ssh.
			if err := hostkey.Pin(sshDir, "mybox", boxKey.PublicKey()); err != nil {
				t.Fatalf("Pin: %v", err)
			}

			pinned, err := os.ReadFile(knownHosts)
			if err != nil {
				t.Fatalf("reading known_hosts: %v", err)
			}

			if out, err := run(box); err != nil {
				t.Errorf("with the key pinned, ssh did not connect to the box: %v: %s", err, out)
			}

			if out, err := run(impostor); err == nil || !strings.Contains(out, "Host key verification failed") {
				t.Errorf("with the key pinned, ssh to a server with another host key = %v: %s", err, out)
			}

			if got, _ := os.ReadFile(knownHosts); string(got) != string(pinned) {
				t.Errorf("known_hosts = %q, want it unchanged: %q", got, pinned)
			}

			if got := box.Commands(); len(got) != 1 {
				t.Errorf("ssh ran %v on the box, want 'true' once", got)
			}

			if got := impostor.Commands(); len(got) != 0 {
				t.Errorf("ssh ran %v on a server with another host key", got)
			}
		})
	}
}

// saveTestBox saves the state of a running box, mybox, in dataDir, with its
// SSH server on port.
func saveTestBox(t *testing.T, dataDir string, port int) *state.Box {
	t.Helper()

	box := tailnetBox(state.StatusUp)
	box.SSHPort = port

	if err := state.Save(state.Path(datadir.BoxDir(dataDir, box.Name)), box, discardLog()); err != nil {
		t.Fatalf("saving the box: %v", err)
	}

	return box
}
