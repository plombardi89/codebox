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
)

// TestSSHBaseArgs_CheckThePinnedHostKey: ssh is pointed at the box's own
// known_hosts file and alias, so it checks the key codebox pinned wherever
// the box is reached, and strictly: it connects to no box whose key is not
// pinned, and pins none itself, codebox being the only writer of the file.
func TestSSHBaseArgs_CheckThePinnedHostKey(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "my data")

	args, err := sshBaseArgs(dataDir, "mybox", 2222)
	if err != nil {
		t.Fatalf("sshBaseArgs: %v", err)
	}

	knownHosts := hostkey.Path(datadir.SSHDir(dataDir, "mybox"))

	for _, want := range []string{
		"IdentitiesOnly=yes",
		// ssh parses -o as a line of its config file, so the path, which
		// has a space, is quoted.
		`UserKnownHostsFile="` + knownHosts + `"`,
		"HostKeyAlias=codebox-mybox",
		"StrictHostKeyChecking=yes",
		// Nor does ssh record the box's address, or other keys it offers.
		"CheckHostIP=no",
		"UpdateHostKeys=no",
		// Nothing else vouches for a key -- a global known_hosts file with
		// an entry under the alias -- and no shared connection, which makes
		// no host key check of its own, skips the check.
		"GlobalKnownHostsFile=/dev/null",
		"ControlMaster=no",
		"ControlPath=none",
	} {
		if i := slices.Index(args, want); i < 1 || args[i-1] != "-o" {
			t.Errorf("ssh arguments %q do not include -o %s", args, want)
		}
	}

	for _, arg := range args {
		if strings.Contains(arg, "UserKnownHostsFile=/dev/null") || strings.HasPrefix(arg, "StrictHostKeyChecking=") &&
			arg != "StrictHostKeyChecking=yes" {
			t.Errorf("ssh arguments %q do not check the host key strictly", args)
		}
	}
}

// TestSSHBaseArgs_OnlyThePinVouchesForTheBox runs ssh -G with the box's
// options and a config file of settings the user or the system may make for
// every host, which would let something other than the box's pin vouch for
// it, skip the check, or have ssh record keys itself. None of them may apply.
func TestSSHBaseArgs_OnlyThePinVouchesForTheBox(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}

	config := filepath.Join(t.TempDir(), "config")
	ambient := "Host *\n    GlobalKnownHostsFile /etc/ssh/ssh_known_hosts\n" +
		"    ControlMaster auto\n    ControlPath ~/.ssh/cm-%r@%h:%p\n    ControlPersist 10m\n" +
		"    StrictHostKeyChecking accept-new\n    CheckHostIP yes\n    UpdateHostKeys yes\n"

	if err := os.WriteFile(config, []byte(ambient), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	base, err := sshBaseArgs(t.TempDir(), "mybox", 2222)
	if err != nil {
		t.Fatalf("sshBaseArgs: %v", err)
	}

	cmd := exec.CommandContext(t.Context(), sshPath, slices.Concat([]string{"-G", "-F", config}, base,
		[]string{"dev@192.0.2.1"})...)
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
		"hostkeyalias":          "codebox-mybox",
		"globalknownhostsfile":  "/dev/null",
		"controlmaster":         "false",
		"controlpath":           "",
		"stricthostkeychecking": "true",
		"checkhostip":           "no",
		"updatehostkeys":        "false",
	} {
		if got[keyword] != want {
			t.Errorf("ssh -G: %s = %q, want %q", keyword, got[keyword], want)
		}
	}
}

// TestSSHBaseArgs_RefusesAPathSSHWouldMisread: ssh expands %-tokens in a
// known_hosts path, so a data directory with one is refused rather than
// pointing ssh at another file.
func TestSSHBaseArgs_RefusesAPathSSHWouldMisread(t *testing.T) {
	if args, err := sshBaseArgs(filepath.Join(t.TempDir(), "pct%d"), "mybox", 2222); err == nil {
		t.Errorf("sshBaseArgs = %q, want the path refused", args)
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
// and refuses another key -- with HashKnownHosts too, as Debian and Ubuntu
// set it. The data directory's path has a space, which the options must
// carry.
//
// ssh is run with -F /dev/null and no agent, so nothing of the developer's
// configuration applies, and it reads only the test's known_hosts file.
func TestOpenSSH_ConnectsOnlyToThePinnedKey(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}

	t.Setenv("HOME", t.TempDir())

	isolated := []string{"-o", "BatchMode=yes", "-o", "IdentityAgent=none", "-o", "ConnectTimeout=10"}

	for name, connect := range map[string]func(t *testing.T, dataDir string, port int) ([]string, error){
		"command-line options": func(_ *testing.T, dataDir string, port int) ([]string, error) {
			base, err := sshBaseArgs(dataDir, "mybox", port)

			return slices.Concat([]string{"-F", "/dev/null"}, isolated, base, []string{"dev@127.0.0.1"}), err
		},
		"command-line options, hashed": func(_ *testing.T, dataDir string, port int) ([]string, error) {
			base, err := sshBaseArgs(dataDir, "mybox", port)

			return slices.Concat([]string{"-F", "/dev/null", "-o", "HashKnownHosts=yes"}, isolated, base,
				[]string{"dev@127.0.0.1"}), err
		},
		"ssh_config entry": func(t *testing.T, dataDir string, port int) ([]string, error) {
			t.Helper()

			_, keyID, err := boxKey(dataDir, "mybox")
			if err != nil {
				t.Fatalf("reading key ID: %v", err)
			}

			if err := sshconfig.WriteBoxEntry(dataDir, "mybox", keyID, "127.0.0.1", port); err != nil {
				return nil, err
			}

			return slices.Concat([]string{"-F", sshconfig.ConfigPath(dataDir)}, isolated,
				[]string{sshconfig.InternalAlias("mybox", keyID)}), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			dataDir := filepath.Join(t.TempDir(), "my data")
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

				args, err := connect(t, dataDir, srv.port)
				if err != nil {
					t.Fatalf("building the ssh command: %v", err)
				}

				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()

				cmd := exec.CommandContext(ctx, sshPath, append(args, "true")...)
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
