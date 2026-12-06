package cli

import (
	"context"
	"net"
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
// the box is reached, pins one itself if none is, and refuses a change.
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
		"StrictHostKeyChecking=accept-new",
	} {
		if i := slices.Index(args, want); i < 1 || args[i-1] != "-o" {
			t.Errorf("ssh arguments %q do not include -o %s", args, want)
		}
	}

	for _, arg := range args {
		if strings.Contains(arg, "/dev/null") || arg == "StrictHostKeyChecking=no" {
			t.Errorf("ssh arguments %q still ignore the host key", args)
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

// TestOpenSSH_PinsOnFirstUseAndRefusesAChange runs the system's ssh, as
// 'codebox ssh', the OpenCode tunnel and file sync run it, against test
// servers. It pins the box's key on first contact, under the alias codebox
// checks, and refuses another key once one is pinned, whether codebox or ssh
// pinned it -- including with HashKnownHosts, as Debian and Ubuntu set it.
// The data directory's path has a space, which the options must carry.
//
// ssh is run with -F /dev/null and no agent, so nothing of the developer's
// configuration applies, and it reads and writes only the test's
// known_hosts file.
func TestOpenSSH_PinsOnFirstUseAndRefusesAChange(t *testing.T) {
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

			// First contact: ssh pins the box's key, and codebox reads it.
			if out, err := run(box); err != nil {
				t.Fatalf("ssh did not connect to the box with nothing pinned: %v: %s", err, out)
			}

			written, err := os.ReadFile(knownHosts)
			if err != nil {
				t.Fatalf("ssh pinned nothing: %v", err)
			}

			// ssh records the alias as codebox does, unless it hashes it.
			switch hashed := strings.HasSuffix(name, "hashed"); {
			case hashed && !strings.HasPrefix(string(written), "|1|"):
				t.Errorf("known_hosts = %q, want the alias hashed", written)
			case !hashed && string(written) != pinnedLine(boxKey.PublicKey()):
				t.Errorf("known_hosts = %q, want %q", written, pinnedLine(boxKey.PublicKey()))
			}

			verifier := hostkey.NewVerifier(sshDir, "mybox")
			remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: box.port}

			if err := verifier.Check("", remote, boxKey.PublicKey()); err != nil || verifier.Unpinned() != nil {
				t.Errorf("codebox does not find the key ssh pinned: %v (unpinned %v)", err, verifier.Unpinned())
			}

			// ssh's pin first, then codebox's in its place.
			for _, step := range []struct {
				pinnedBy string
				setup    func()
			}{
				{"ssh", func() {}},
				{"codebox", func() {
					if err := hostkey.Reset(sshDir); err != nil {
						t.Fatalf("Reset: %v", err)
					}

					if err := hostkey.Pin(sshDir, "mybox", boxKey.PublicKey()); err != nil {
						t.Fatalf("Pin: %v", err)
					}
				}},
			} {
				step.setup()

				pinned, err := os.ReadFile(knownHosts)
				if err != nil {
					t.Fatalf("reading known_hosts: %v", err)
				}

				if out, err := run(box); err != nil {
					t.Errorf("with the key pinned by %s, ssh did not connect to the box: %v: %s", step.pinnedBy, err, out)
				}

				if out, err := run(impostor); err == nil || !strings.Contains(out, "Host key verification failed") {
					t.Errorf("with the key pinned by %s, ssh to a server with another host key = %v: %s",
						step.pinnedBy, err, out)
				}

				if got, _ := os.ReadFile(knownHosts); string(got) != string(pinned) {
					t.Errorf("with the key pinned by %s, known_hosts = %q, want it unchanged: %q",
						step.pinnedBy, got, pinned)
				}
			}

			if got := impostor.Commands(); len(got) != 0 {
				t.Errorf("ssh ran %v on a server with another host key", got)
			}
		})
	}
}
