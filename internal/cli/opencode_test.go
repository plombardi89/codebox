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

// TestTunnelArgs_FailOnABusyPort covers attaching to the wrong server: ssh
// only warned when the local port was taken and kept running, so the health
// check succeeded against whatever held the port -- another box's tunnel or
// a local 'opencode serve'.
func TestTunnelArgs_FailOnABusyPort(t *testing.T) {
	args := tunnelArgs("/key", 2222, 51234, "codebox-mybox.ts.net")

	if !slices.Contains(args, "ExitOnForwardFailure=yes") {
		t.Errorf("tunnel arguments %v do not make a failed forward fatal", args)
	}

	if !slices.Contains(args, "51234:127.0.0.1:4096") {
		t.Errorf("tunnel arguments %v do not forward the chosen port", args)
	}
}

func TestFreeLocalPort(t *testing.T) {
	port, err := freeLocalPort(context.Background())
	if err != nil {
		t.Fatalf("freeLocalPort: %v", err)
	}

	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("the returned port %d is not free: %v", port, err)
	}

	_ = ln.Close()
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
// its stderr was discarded, so the user saw only "SSH tunnel exited".
func TestOpenCode_ReportsWhyTheTunnelFailed(t *testing.T) {
	env := newTestEnv(t)

	box := tailnetBox(state.StatusUp)
	box.Network = state.NetworkPublic
	writeExistingBox(t, env, box)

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

// TestConnections_OfferOnlyTheBoxKey covers users with many agent keys: ssh
// offered each before the box's key and hit sshd's MaxAuthTries.
func TestConnections_OfferOnlyTheBoxKey(t *testing.T) {
	if args := tunnelArgs("/key", 2222, 51234, "host"); !slices.Contains(args, "IdentitiesOnly=yes") {
		t.Errorf("tunnel arguments %v offer agent keys", args)
	}

	env := newTestEnvWithBox(t)

	if err := env.run("ssh", "mybox", "--manual"); err != nil {
		t.Fatalf("ssh --manual: %v", err)
	}

	if !strings.Contains(env.out.String(), "IdentitiesOnly=yes") {
		t.Errorf("ssh command %q offers agent keys", env.out)
	}
}
