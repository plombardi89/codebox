package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/interrupt"
	"github.com/plombardi89/codebox/internal/logging"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/tailnet"
	"github.com/plombardi89/codebox/internal/terminal"
)

func TestReportError_RebuildRefusal(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusUp)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	env.provider.rebuildErr = &provider.SizeUnavailableError{
		Size: "large", Region: "west", Hint: "Choose another size with --hetzner-size.", Reason: "provider diagnostic",
	}

	err := env.run("up", "mybox", "--recreate", "--yes")
	if !errors.Is(err, env.provider.rebuildErr) || len(env.provider.destroyRequests) != 0 || env.out.Len() != 0 {
		t.Fatal("expected the original refusal before destruction, with no result")
	}

	var (
		buf   bytes.Buffer
		level slog.LevelVar
	)

	out := terminal.New(&buf)
	log := logging.New(out, &level)
	ReportError(out, log, err)

	want := "Error: VM size unavailable.\n\n  Size    large\n  Region  west\n\n  Choose another size with --hetzner-size.\n\n  Nothing was destroyed.\n"
	if got := buf.String(); got != want {
		t.Errorf("default error = %q, want %q", got, want)
	}

	buf.Reset()
	level.Set(slog.LevelDebug)
	ReportError(out, log, err)

	if got := buf.String(); !strings.Contains(got, "provider diagnostic") || !strings.HasSuffix(got, want) || strings.Contains(got, testAuthKey) {
		t.Error("verbose mode should add the provider diagnostic without exposing the join key")
	}
}

func TestReportError_InterruptedCleanup(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(&interrupt.SignalError{})

	interrupted := operationError("stop", "mybox", context.Canceled)

	if interrupt.ShouldReport(ctx, interrupted) {
		t.Fatal("explaining cancellation made it look like a command failure")
	}

	var buf bytes.Buffer

	err := errors.Join(interrupted, errors.New("cleanup failed\x1b[2J\r"))
	if !interrupt.ShouldReport(ctx, err) {
		t.Fatal("cleanup failure lost after cancellation")
	}

	ReportError(terminal.New(&buf), discardLog(), err)

	if got := buf.String(); !strings.Contains(got, `cleanup failed\x1b[2J\x0d`) || strings.ContainsAny(got, "\x1b\r") {
		t.Errorf("unsafe or missing cleanup error: %q", got)
	}
}

func TestConnectionError_PreservesEarlierSSHFailure(t *testing.T) {
	cause := fmt.Errorf("SSH not ready after 30s: %w; before that, %w: policy refused login", tailnet.ErrPeerNotOnline, errLoginRefused)
	err := explainUnreachable("mybox", cause)

	if !errors.Is(err, tailnet.ErrPeerNotOnline) || !errors.Is(err, errLoginRefused) ||
		!strings.Contains(err.Error(), "policy refused login") || strings.Contains(err.Error(), "codebox up") {
		t.Errorf("lost the login refusal or suggested starting the box: %v", err)
	}
}

func TestArgumentGuidance(t *testing.T) {
	env := newTestEnv(t)
	for _, args := range [][]string{{"ssh"}, {"filesync", "start", "mybox"}, {"down", "mybox", "extra"}} {
		err := env.run(args...)
		if err == nil || !strings.Contains(err.Error(), "Usage: codebox "+args[0]) || strings.Contains(err.Error(), "arg(s)") {
			t.Errorf("%v: expected command-specific usage, got %v", args, err)
		}
	}
}

func TestMissingAuthKeyUsesConfiguredTag(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TAILSCALE_AUTHKEY", "")
	t.Setenv(tailnet.TagEnv, "tag:development")

	err := env.run("up", "mybox", "--wait", "0")
	if err == nil || !strings.Contains(err.Error(), "tag:development") ||
		!strings.Contains(err.Error(), "https://login.tailscale.com/admin/settings/keys") || len(env.provider.upRequests) != 0 {
		t.Errorf("expected key setup guidance before provisioning: %v", err)
	}
}
