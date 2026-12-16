package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/sshconfig"
)

// Tunnel tests need a local client on PATH but never reach the attach step.
func fakeOpenCode(t *testing.T, bin string) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// TestTunnelArgs_FailOnABusyPort guards against attaching to the wrong
// server: if ssh only warned that the local port was taken, the health check
// would succeed against whatever held it -- another box's tunnel or a local
// 'opencode serve'.
func TestTunnelArgs_FailOnABusyPort(t *testing.T) {
	target := sshTarget{options: []string{"-F", "/data/ssh_config", "-o", "HostName=192.0.2.1"}, destination: "codebox-mybox"}

	args := tunnelArgs(target, 51234)

	if !slices.Contains(args, "ExitOnForwardFailure=yes") {
		t.Errorf("tunnel arguments %v do not make a failed forward fatal", args)
	}

	// The local end is bound to loopback explicitly: without an address,
	// ssh binds every interface when GatewayPorts is set, exposing OpenCode
	// to the network.
	if !slices.Contains(args, "127.0.0.1:51234:127.0.0.1:4096") {
		t.Errorf("tunnel arguments %v do not forward the chosen loopback port", args)
	}

	// The tunnel reaches the box as 'codebox ssh' does, the destination
	// coming last.
	if !slices.Equal(args[:len(target.options)], target.options) || args[len(args)-1] != target.destination {
		t.Errorf("tunnel arguments %v do not start with the box's ssh options %v and end with %s",
			args, target.options, target.destination)
	}
}

// TestOpenCode_TunnelUsesCodeboxsOwnConfig: the tunnel's ssh reads codebox's
// ssh_config alone, and is told on the command line where the box is now, as
// 'codebox ssh' is. The box's entry is pointed there first.
func TestOpenCode_TunnelUsesCodeboxsOwnConfig(t *testing.T) {
	for name, tt := range map[string]struct {
		args      []string
		wantHost  string
		wantEntry string
	}{
		"tailnet": {args: []string{"opencode", "mybox"}, wantHost: tailnetName, wantEntry: tailnetName},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.onTailnet()

			bin := t.TempDir()
			fakeOpenCode(t, bin)

			argsFile := filepath.Join(bin, "args")
			fakeSSH := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\nexit 255\n"

			if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(fakeSSH), 0o700); err != nil {
				t.Fatalf("writing fake ssh: %v", err)
			}

			t.Setenv("PATH", bin)

			if err := env.run(tt.args...); err == nil {
				t.Fatal("opencode succeeded although the tunnel failed")
			}

			if env.out.Len() != 0 || !strings.HasPrefix(env.errOut.String(), "Opening OpenCode on mybox\n") {
				t.Errorf("unexpected tunnel output: stdout %q, stderr %q", env.out, env.errOut)
			}

			recorded, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatalf("ssh was not run: %v", err)
			}

			args := strings.Split(strings.TrimSuffix(string(recorded), "\n"), "\n")

			// The box's options are the entry's alone: none of them is on the
			// command line but the address, and what checks the host key.
			// The local port is a free one.
			want := slices.Concat(boxSSHOptions(env, tt.wantHost),
				[]string{"-o", "ExitOnForwardFailure=yes", "-N", "-L", "", testAlias})
			forward := len(want) - 2

			if len(args) == len(want) {
				want[forward] = args[forward]
			}

			if !slices.Equal(args, want) || !regexp.MustCompile(`^127\.0\.0\.1:\d+:127\.0\.0\.1:4096$`).MatchString(want[forward]) {
				t.Errorf("ssh arguments %q, want %q, forwarding a loopback port to 4096", args, want)
			}

			if entry, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); !strings.Contains(string(entry), "HostName "+tt.wantEntry+"\n") {
				t.Errorf("ssh_config = %q, want the entry pointed at %s", entry, tt.wantEntry)
			}
		})
	}
}

// TestOpenCode_RefusesAPortInUse: with an explicit --port that something
// already listens on, the health check could reach that service before ssh
// failed to bind, and the TUI attach to it. The port is checked first, and
// no tunnel is started.
func TestOpenCode_RefusesAPortInUse(t *testing.T) {
	env := newTestEnv(t)
	env.onTailnet()

	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	bin := t.TempDir()
	fakeOpenCode(t, bin)

	started := filepath.Join(bin, "started")
	fakeSSH := "#!/bin/sh\n: > '" + started + "'\necho 'ssh failed' >&2\nexit 255\n"

	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(fakeSSH), 0o700); err != nil {
		t.Fatalf("writing fake ssh: %v", err)
	}

	t.Setenv("PATH", bin)

	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	err = env.run("opencode", "mybox", "--port", port)
	if err == nil || !strings.Contains(err.Error(), "in use") || !strings.Contains(err.Error(), "--port") {
		t.Errorf("error = %v, want the port reported in use", err)
	}

	if _, err := os.Stat(started); err == nil {
		t.Error("the tunnel was started on a port already in use")
	}
}

func TestCheckLocalPortFree(t *testing.T) {
	port, err := freeLocalPort(context.Background())
	if err != nil {
		t.Fatalf("freeLocalPort: %v", err)
	}

	if err := checkLocalPortFree(context.Background(), port); err != nil {
		t.Errorf("checkLocalPortFree(%d) = %v for a free port", port, err)
	}
}

func TestTailBuffer_KeepsTheEnd(t *testing.T) {
	b := &tailBuffer{limit: 8}

	_, _ = b.Write([]byte("0123456789"))
	_, _ = b.Write([]byte("ab"))

	if got := b.String(); got != "456789ab" {
		t.Errorf("tail = %q, want the last 8 bytes", got)
	}
}

// TestOpenCode_ReportsWhyTheTunnelFailed covers a tunnel that exits at once:
// the error carries ssh's own explanation.
func TestOpenCode_ReportsWhyTheTunnelFailed(t *testing.T) {
	env := newTestEnv(t)

	env.onTailnet()

	bin := t.TempDir()
	fakeOpenCode(t, bin)

	fakeSSH := "#!/bin/sh\necho 'bind [127.0.0.1]:4096: Address already in use' >&2\nexit 255\n"

	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(fakeSSH), 0o700); err != nil {
		t.Fatalf("writing fake ssh: %v", err)
	}

	t.Setenv("PATH", bin)

	err := env.run("opencode", "mybox")
	if err == nil {
		t.Fatal("opencode succeeded although the tunnel failed")
	}

	if !strings.Contains(err.Error(), "Address already in use") {
		t.Errorf("error = %q, want ssh's own explanation", err)
	}
}
