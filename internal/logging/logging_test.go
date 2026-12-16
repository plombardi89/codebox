package logging

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestNew_LevelVarChange(t *testing.T) {
	var levelVar slog.LevelVar
	levelVar.Set(slog.LevelInfo)

	log := New(io.Discard, &levelVar)

	// Debug should be disabled at INFO.
	if log.Handler().Enabled(context.TODO(), slog.LevelDebug) {
		t.Error("INFO level should not enable debug")
	}

	// Switch to DEBUG at runtime.
	levelVar.Set(slog.LevelDebug)

	if !log.Handler().Enabled(context.TODO(), slog.LevelDebug) {
		t.Error("after switching to DEBUG, debug should be enabled")
	}
}

func TestHumanAndVerboseOutput(t *testing.T) {
	var (
		buf   bytes.Buffer
		level slog.LevelVar
	)

	log := New(&buf, &level).With("name", "mybox", "token", "never-print-this")
	log.Debug("calling provider.Up")
	log.Info("starting VM", "vm_name", "internal-id")
	log.Warn("setup incomplete", "error", errors.New("failed\x1b[2J"))
	log.WithGroup("credentials").Error("login failed", "name", "never-print-this")

	want := "  Starting VM\nWarning: mybox: Setup incomplete: failed\\x1b[2J\nError: mybox: Login failed\n"
	if got := buf.String(); got != want {
		t.Fatalf("human output = %q, want %q", got, want)
	}

	buf.Reset()
	level.Set(slog.LevelDebug)
	log.Debug("calling provider.Up", "provider", "azure")
	log.WithGroup("credentials").Warn("login failed", "name", "never-print-this")

	got := buf.String()
	for _, field := range []string{"time=", "level=DEBUG", "level=WARN", "calling provider.Up", "provider=azure", "name=mybox", Placeholder} {
		if !strings.Contains(got, field) {
			t.Errorf("verbose output lacks %q", field)
		}
	}

	if strings.Contains(got, "never-print-this") {
		t.Error("verbose output included a secret")
	}
}
