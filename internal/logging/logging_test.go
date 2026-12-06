package logging

import (
	"context"
	"io"
	"log/slog"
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
