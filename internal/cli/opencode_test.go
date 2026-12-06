package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/state"
)

// TestTunnelArgs_FailOnABusyPort guards against attaching to the wrong
// server: if ssh only warned that the local port was taken, the health check
// would succeed against whatever held it -- another box's tunnel or a local
// 'opencode serve'.
func TestTunnelArgs_FailOnABusyPort(t *testing.T) {
	args := tunnelArgs("/key", 2222, 51234, "codebox-mybox.ts.net")

	if !slices.Contains(args, "ExitOnForwardFailure=yes") {
		t.Errorf("tunnel arguments %v do not make a failed forward fatal", args)
	}

	if !slices.Contains(args, "51234:127.0.0.1:4096") {
		t.Errorf("tunnel arguments %v do not forward the chosen port", args)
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
