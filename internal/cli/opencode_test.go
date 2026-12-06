package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/state"
)

// TestTunnelArgs_FailOnABusyPort guards against attaching to the wrong
// server: if ssh only warned that the local port was taken, the health check
// would succeed against whatever held it -- another box's tunnel or a local
// 'opencode serve'.
func TestTunnelArgs_FailOnABusyPort(t *testing.T) {
	base, err := sshBaseArgs(t.TempDir(), "mybox", 2222)
	if err != nil {
		t.Fatalf("sshBaseArgs: %v", err)
	}

	args := tunnelArgs(base, 51234, "codebox-mybox.ts.net")

	if !slices.Contains(args, "ExitOnForwardFailure=yes") {
		t.Errorf("tunnel arguments %v do not make a failed forward fatal", args)
	}

	// The local end is bound to loopback explicitly: without an address,
	// ssh binds every interface when the user's config sets GatewayPorts,
	// exposing OpenCode to their network.
	if !slices.Contains(args, "127.0.0.1:51234:127.0.0.1:4096") {
		t.Errorf("tunnel arguments %v do not forward the chosen loopback port", args)
	}

	// The tunnel checks the box's host key as 'codebox ssh' does.
	if !slices.Equal(args[:len(base)], base) {
		t.Errorf("tunnel arguments %v do not start with the box's ssh options %v", args, base)
	}
}

// TestOpenCode_RefusesAPortInUse: with an explicit --port that something
// already listens on, the health check could reach that service before ssh
// failed to bind, and the TUI attach to it. The port is checked first, and
// no tunnel is started.
func TestOpenCode_RefusesAPortInUse(t *testing.T) {
	env := newTestEnv(t)

	box := tailnetBox(state.StatusUp)
	box.Network = state.NetworkPublic
	writeExistingBox(t, env, box)

	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	bin := t.TempDir()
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

	box := tailnetBox(state.StatusUp)
	box.Network = state.NetworkPublic
	writeExistingBox(t, env, box)
	pin(t, env, newHostKey(t).PublicKey())

	bin := t.TempDir()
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
