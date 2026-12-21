package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/sshconfig"
)

// TestSSH_RunsSSHWithCodeboxsOwnConfig: ssh reads codebox's ssh_config
// alone, with -F, and is told on the command line where to find the box's
// machine, and which host keys it may present: the box's entry is pointed at
// the machine first, and nothing is written in ~/.ssh. None of the entry's
// other options is repeated on the command line: the entry is the one place
// they are set. Piped input disables terminal allocation; --manual leaves
// that decision to the shell running the printed command.
func TestSSH_RunsSSHWithCodeboxsOwnConfig(t *testing.T) {
	for name, tt := range map[string]struct {
		args      []string
		wantHost  string
		wantEntry string
	}{
		"ssh":          {args: []string{"ssh", "mybox"}, wantHost: tailnetName, wantEntry: tailnetName},
		"ssh --manual": {args: []string{"ssh", "mybox", "--manual"}, wantHost: tailnetName, wantEntry: tailnetName},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.onTailnet()

			var ran []string

			stubExecSSH(t, func(args []string) { ran = args })

			if err := env.run(tt.args...); err != nil {
				t.Fatalf("%v: %v", tt.args, err)
			}

			want := []string{"ssh"}
			if !slices.Contains(tt.args, "--manual") {
				want = append(want, "-T")
			}

			want = slices.Concat(want, boxSSHOptions(env, tt.wantHost), []string{testAlias})

			if announced := strings.Contains(env.errOut.String(), "Connecting to mybox"); announced == slices.Contains(tt.args, "--manual") {
				t.Errorf("unexpected SSH progress: %q", env.errOut)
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
				"Host codebox-mybox " + testAlias + "\n",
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

// TestSSH_UserSSHConfig: --user-ssh-config includes codebox's ssh_config in
// ~/.ssh/config, once, at the top, backing the file up first, and connects
// through the user's configuration -- without -F -- to the node alias of the
// box's machine, which no other machine has. The box's options all come on
// the command line, where they win over the user's own. --manual prints the
// same command, and includes the file too.
func TestSSH_UserSSHConfig(t *testing.T) {
	for _, manual := range []bool{false, true} {
		t.Run(fmt.Sprintf("manual=%v", manual), func(t *testing.T) {
			env := newTestEnv(t)
			env.onTailnet()

			const original = "Host prod\n    HostName prod.example.com\n"

			userConfig := filepath.Join(env.home, ".ssh", "config")
			if err := os.MkdirAll(filepath.Dir(userConfig), 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}

			if err := os.WriteFile(userConfig, []byte(original), 0o600); err != nil {
				t.Fatalf("writing ~/.ssh/config: %v", err)
			}

			var ran []string

			stubExecSSH(t, func(args []string) { ran = args })

			args := []string{"ssh", "mybox", "--user-ssh-config"}
			if manual {
				args = append(args, "--manual")
			}

			for range 2 {
				if err := env.run(args...); err != nil {
					t.Fatalf("%v: %v", args, err)
				}
			}

			opts, err := sshconfig.Options(env.dataDir, "mybox", tailnetName, testNode)
			if err != nil {
				t.Fatalf("Options: %v", err)
			}

			want := slices.Concat([]string{"ssh"}, sshconfig.Flags(opts...), []string{testAlias})

			if manual {
				if got := env.out.String(); got != shellJoin(want)+"\n" || ran != nil {
					t.Errorf("printed %q and ran %q, want only %q printed", got, ran, shellJoin(want))
				}
			} else if !slices.Equal(ran, want) {
				t.Errorf("ran %q, want %q", ran, want)
			}

			include := `Include "` + sshconfig.ConfigPath(env.dataDir) + `"` + "\n"

			if got, _ := os.ReadFile(userConfig); string(got) != include+"\n"+original {
				t.Errorf("~/.ssh/config = %q, want the Include once, at the top, and the rest as it was", got)
			}

			if got, _ := os.ReadFile(userConfig + ".codebox-backup"); string(got) != original {
				t.Errorf("backup = %q, want the config as it was", got)
			}

			if entry, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); !strings.Contains(string(entry), "HostName "+tailnetName+"\n") {
				t.Errorf("ssh_config = %q, want the entry pointed at %s", entry, tailnetName)
			}
		})
	}
}

// TestSSH_UserSSHConfig_OnlyThePinVouchesForTheBox runs ssh -G as
// --user-ssh-config runs ssh, over a user configuration that sets, before
// the Include and for every host, what would let something other than the
// box's pin vouch for it: the box's options on the command line win.
func TestSSH_UserSSHConfig_OnlyThePinVouchesForTheBox(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}

	env := newTestEnv(t)
	env.onTailnet()

	var ran []string

	stubExecSSH(t, func(args []string) { ran = args })

	if err := env.run("ssh", "mybox", "--user-ssh-config"); err != nil {
		t.Fatalf("ssh --user-ssh-config: %v", err)
	}

	// ssh reads ~/.ssh/config from the password database, not $HOME, so
	// the user's configuration is given with -F here.
	userConfig := filepath.Join(t.TempDir(), "config")
	ambient := "Host *\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n" +
		"    GlobalKnownHostsFile /etc/ssh/ssh_known_hosts\n    ControlMaster auto\n    ControlPath /tmp/cm-%C\n" +
		"    CheckHostIP yes\n    UpdateHostKeys yes\n    HostName 203.0.113.66\n    Port 22\n    User root\n" +
		"    IdentitiesOnly no\n    HostKeyAlias someone-else\n" +
		"    VerifyHostKeyDNS yes\n    KnownHostsCommand /bin/echo someone-else\n" +
		`Include "` + sshconfig.ConfigPath(env.dataDir) + `"` + "\n"

	if err := os.WriteFile(userConfig, []byte(ambient), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	cmd := exec.CommandContext(t.Context(), sshPath, slices.Concat([]string{"-G", "-F", userConfig}, ran[1:])...)
	cmd.Env = []string{"HOME=" + t.TempDir()}

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ssh -G: %v", err)
	}

	got := map[string]string{}

	for line := range strings.Lines(string(out)) {
		if keyword, value, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			got[keyword] = value
		}
	}

	for keyword, want := range map[string]string{
		"hostname":              tailnetName,
		"port":                  "22",
		"user":                  "dev",
		"identitiesonly":        "yes",
		"pubkeyauthentication":  "false",
		"userknownhostsfile":    sshconfig.KnownHostsPath(env.dataDir),
		"hostkeyalias":          testAlias,
		"globalknownhostsfile":  "/dev/null",
		"controlmaster":         "false",
		"controlpath":           "",
		"stricthostkeychecking": "true",
		"checkhostip":           "no",
		"updatehostkeys":        "false",
		"verifyhostkeydns":      "false",
		"knownhostscommand":     "",
	} {
		if got[keyword] != want {
			t.Errorf("ssh -G: %s = %q, want %q", keyword, got[keyword], want)
		}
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
			env := newTestEnv(t)
			env.dataDir = filepath.Join(t.TempDir(), "pct%d")
			env.onTailnet()

			ran := false

			stubExecSSH(t, func([]string) { ran = true })
			fakeOpenCode(t, os.Getenv("PATH"))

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

func TestMissingLocalToolsFailBeforeWaiting(t *testing.T) {
	for _, tt := range []struct {
		command []string
		missing string
	}{
		{[]string{"ssh", "mybox"}, "ssh"},
		{[]string{"auth", "github", "mybox", "--with-token"}, "ssh"},
		{[]string{"opencode", "mybox"}, "ssh"},
		{[]string{"opencode", "mybox"}, "opencode"},
	} {
		t.Run(tt.command[0]+"/"+tt.missing, func(t *testing.T) {
			env := newTestEnv(t)
			bin := t.TempDir()
			t.Setenv("PATH", bin)

			if tt.missing == "opencode" {
				fakeSSHTools(t, bin)
			} else {
				fakeOpenCode(t, bin)
			}

			err := env.run(append(tt.command, "--wait", "1m", "--timeout", "1s")...)
			if !errors.Is(err, exec.ErrNotFound) || !strings.Contains(err.Error(), "Cannot find "+tt.missing) || env.tailnet.reads != 0 {
				t.Errorf("got %v after %d tailnet reads, want missing %s before connecting", err, env.tailnet.reads, tt.missing)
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

// TestOpenSSH_ConnectsOnlyToTheMachinesKeys runs the system's ssh, as
// 'codebox ssh', the OpenCode tunnel and file sync run it, against test
// servers -- and its scp, as file sync's mutagen daemon runs it through the
// wrappers codebox writes, with mutagen's own options. With no key recorded
// for the box's machine it refuses the box, and records nothing: codebox
// records the machine's keys, as the tailnet lists them, before running ssh,
// and is the only writer of its known_hosts file. Once codebox has recorded
// them, ssh connects to the box and refuses another key. The data
// directory's path has a space and a quote, which the options, and the
// wrappers, must carry.
//
// ssh reads only codebox's ssh_config, given with -F, or as
// --user-ssh-config has it read the user's configuration, a file that
// includes it after settings of the user's own that would have ssh take any
// key. It has no agent, so nothing of the developer's configuration applies,
// and it reads only the test's known_hosts file.
func TestOpenSSH_ConnectsOnlyToTheMachinesKeys(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}

	if _, err := exec.LookPath("scp"); err != nil {
		t.Skip("scp is not installed")
	}

	t.Setenv("HOME", t.TempDir())

	isolated := []string{"-o", "BatchMode=yes", "-o", "IdentityAgent=none", "-o", "ConnectTimeout=10"}

	// The options mutagen runs ssh and scp with.
	mutagenOpts := []string{"-oConnectTimeout=5", "-oServerAliveInterval=10", "-oServerAliveCountMax=1"}

	ranTrue := func(request string) bool { return request == "true" }

	// The box's machine, as the tailnet lists it.
	machine := boxPeer("mybox", testNode)
	machine.MagicDNS, machine.IPs = false, []netip.Addr{netip.MustParseAddr("127.0.0.1")}

	for name, tt := range map[string]struct {
		// command returns the command that reaches the box at port.
		command func(t *testing.T, dataDir string, port int) []string
		// request reports whether a request the box got is the one the
		// command makes.
		request func(string) bool
		// failsOnceConnected is set for a command that fails even once it
		// has connected to the box.
		failsOnceConnected bool
	}{
		"codebox ssh": {
			command: func(t *testing.T, dataDir string, _ int) []string {
				t.Helper()

				target, err := boxSSHTarget(dataDir, "mybox", machine, false)
				if err != nil {
					t.Fatalf("boxSSHTarget: %v", err)
				}

				return slices.Concat([]string{sshPath}, target.args(isolated...), []string{"true"})
			},
			request: ranTrue,
		},
		"codebox ssh --user-ssh-config": {
			command: func(t *testing.T, dataDir string, port int) []string {
				t.Helper()

				target, err := boxSSHTarget(dataDir, "mybox", machine, true)
				if err != nil {
					t.Fatalf("boxSSHTarget: %v", err)
				}

				// ssh reads ~/.ssh/config from the password database, not
				// $HOME, so the user's configuration is given with -F here:
				// the file codebox added its Include to, with settings for
				// every host ahead of it that would have ssh take any key and
				// record it, hashed, as Debian and Ubuntu set it.
				userConfig := filepath.Join(os.Getenv("HOME"), ".ssh", "config")

				const ambient = "Host *\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n" +
					"    HashKnownHosts yes\n    UpdateHostKeys yes\n"

				if content, err := os.ReadFile(userConfig); err != nil {
					t.Fatalf("reading ~/.ssh/config: %v", err)
				} else if !strings.HasPrefix(string(content), ambient) {
					if err := os.WriteFile(userConfig, append([]byte(ambient), content...), 0o600); err != nil {
						t.Fatalf("writing ~/.ssh/config: %v", err)
					}
				}

				// The test's server is not on port 22.
				args := slices.Concat([]string{sshPath, "-F", userConfig}, target.args(isolated...), []string{"true"})
				args[slices.Index(args, "Port=22")] = "Port=" + strconv.Itoa(port)

				return args
			},
			request: ranTrue,
		},
		"ssh_config entry, by the node alias": {
			command: func(_ *testing.T, dataDir string, _ int) []string {
				return slices.Concat([]string{sshPath, "-F", sshconfig.ConfigPath(dataDir)}, isolated,
					[]string{testAlias, "true"})
			},
			request: ranTrue,
		},
		"mutagen's ssh": {
			command: func(t *testing.T, dataDir string, _ int) []string {
				t.Helper()

				return slices.Concat([]string{filepath.Join(writeTestWrappers(t, dataDir), "ssh")}, mutagenOpts, isolated,
					[]string{testAlias, "true"})
			},
			request: ranTrue,
		},
		"mutagen's scp": {
			command: func(t *testing.T, dataDir string, _ int) []string {
				t.Helper()

				file := filepath.Join(dataDir, "file")
				if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
					t.Fatalf("writing: %v", err)
				}

				return slices.Concat([]string{filepath.Join(writeTestWrappers(t, dataDir), "scp"), "-C"}, mutagenOpts,
					isolated, []string{file, testAlias + ":file"})
			},
			// SFTP since OpenSSH 9.0, the scp protocol before.
			request: func(r string) bool { return r == "subsystem sftp" || strings.HasPrefix(r, "scp -t ") },
			// The box ends the session without copying anything.
			failsOnceConnected: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dataDir := filepath.Join(shortTempDir(t), "it's my data")
			knownHosts := sshconfig.KnownHostsPath(dataDir)

			boxKey := newHostKey(t)
			box := startTailscaleSSHServer(t, boxKey, booted)
			impostor := startTailscaleSSHServer(t, newHostKey(t), booted)

			// run runs the command against srv, with the box's entry
			// pointed at it, and returns what it said with its error.
			run := func(srv *testSSHServer) (string, error) {
				t.Helper()

				pointTestEntry(t, dataDir, srv.port)

				args := tt.command(t, dataDir, srv.port)

				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()

				cmd := exec.CommandContext(ctx, args[0], args[1:]...)
				cmd.Env = []string{"HOME=" + t.TempDir()}

				out, err := cmd.CombinedOutput()

				return string(out), err
			}

			// codebox records the machine's keys, as it does before running
			// ssh; with none recorded, ssh refuses the box, and records
			// nothing.
			if err := sshconfig.WriteBox(dataDir, "mybox", "127.0.0.1", testNode,
				[]ssh.PublicKey{boxKey.PublicKey()}); err != nil {
				t.Fatalf("WriteBox: %v", err)
			}

			recorded, err := os.ReadFile(knownHosts)
			if err != nil {
				t.Fatalf("reading known_hosts: %v", err)
			}

			if err := os.Remove(knownHosts); err != nil {
				t.Fatal(err)
			}

			if out, err := run(box); err == nil || !strings.Contains(out, "Host key verification failed") {
				t.Errorf("with nothing recorded, ssh to the box = %v: %s; want it refused", err, out)
			}

			if _, err := os.Stat(knownHosts); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("ssh wrote %s (stat error %v), which only codebox writes", knownHosts, err)
			}

			if err := os.WriteFile(knownHosts, recorded, 0o600); err != nil {
				t.Fatal(err)
			}

			if out, err := run(box); err != nil && !tt.failsOnceConnected {
				t.Errorf("with the keys recorded, ssh did not connect to the box: %v: %s", err, out)
			}

			if out, err := run(impostor); err == nil || !strings.Contains(out, "Host key verification failed") {
				t.Errorf("with the keys recorded, ssh to a server with another host key = %v: %s", err, out)
			}

			if got, _ := os.ReadFile(knownHosts); string(got) != string(recorded) {
				t.Errorf("known_hosts = %q, want it unchanged: %q", got, recorded)
			}

			if got := box.Commands(); len(got) != 1 || !tt.request(got[0]) {
				t.Errorf("the box was asked %q, want the command's request once", got)
			}

			if got := impostor.Commands(); len(got) != 0 {
				t.Errorf("ssh ran %v on a server with another host key", got)
			}
		})
	}
}

// pointTestEntry points mybox's entry in dataDir's ssh_config, for its
// machine testNode, at an SSH server on 127.0.0.1 and port, as the entry
// codebox writes would be on port 22, keeping the host keys recorded.
func pointTestEntry(t *testing.T, dataDir string, port int) {
	t.Helper()

	opts, err := sshconfig.Options(dataDir, "mybox", "127.0.0.1", testNode)
	if err != nil {
		t.Fatalf("Options: %v", err)
	}

	entry := "Host codebox-mybox " + testAlias + "\n"

	for _, o := range opts {
		if o.Keyword == "Port" {
			o.Value = strconv.Itoa(port)
		}

		entry += "    " + o.Keyword + " " + o.Value + "\n"
	}

	if err := os.WriteFile(sshconfig.ConfigPath(dataDir), []byte(entry), 0o600); err != nil {
		t.Fatalf("writing ssh_config: %v", err)
	}
}

// writeTestWrappers writes the ssh and scp file sync's mutagen daemon runs
// for dataDir, and returns the directory they are in.
func writeTestWrappers(t *testing.T, dataDir string) string {
	t.Helper()

	d, err := mutagen.NewDaemon(dataDir, mutagen.Streams{Out: io.Discard, ErrOut: io.Discard}, discardLog())
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}

	if err := d.Prepare(); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	return filepath.Join(mutagen.Dir(dataDir), "bin")
}
