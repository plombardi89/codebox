package cli

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/plombardi89/codebox/internal/logging"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/terminal"
)

// Exercise the CLI and provider handoff on a real terminal. The active step
// must finish with the provider's result, even when up returns early.
func TestLifecycleTerminal(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	for status, result := range map[string]error{"done": nil, "failed": errFakeProvider, "canceled": context.Canceled} {
		t.Run(status, func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.onCreate = func(req provider.Request) error {
				req.Step("Creating network")

				return result
			}

			master, slave := openPTY(t)
			fd := int(slave.Fd()) //nolint:gosec // G115: a file descriptor fits in an int.

			if err := unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
				t.Fatal(err)
			}

			var level slog.LevelVar

			out := terminal.New(slave)
			root := NewRootCommand(env.reg, logging.New(out, &level), &level)
			root.SetOut(out)
			root.SetErr(out)
			root.SetArgs([]string{"up", "mybox", "--wait", "0", "--data-dir", env.dataDir})

			if err := root.ExecuteContext(t.Context()); !errors.Is(err, result) {
				t.Fatalf("up = %v, want %v", err, result)
			}

			if err := slave.Close(); err != nil {
				t.Fatal(err)
			}

			// Linux returns EIO on the master after the slave closes.
			data, err := io.ReadAll(master)
			if err != nil && !errors.Is(err, unix.EIO) {
				t.Fatal(err)
			}

			text := strings.Join(strings.Fields(string(data)), " ")
			if strings.Contains(text, "\x1b") || !strings.Contains(text, "Checking prerequisites done") ||
				!strings.Contains(text, "Creating network "+status) ||
				strings.Contains(text, "mybox is up. Readiness not checked") != (result == nil) {
				t.Errorf("unexpected terminal output: %q", text)
			}
		})
	}
}
