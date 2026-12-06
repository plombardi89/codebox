//go:build unix

// codebox targets Unix-like systems (Linux and macOS). Constraining the
// binary, not each file, gives an unsupported platform one clear error.

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"

	"github.com/plombardi89/codebox/internal/cli"
	"github.com/plombardi89/codebox/internal/interrupt"
	"github.com/plombardi89/codebox/internal/logging"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
)

func main() {
	os.Exit(run())
}

func run() int {
	var levelVar slog.LevelVar

	levelVar.Set(slog.LevelInfo)

	log := logging.New(os.Stderr, &levelVar)

	// A signal cancels this context, so in-flight work can unwind and save
	// the state of anything it created.
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	// Registered before any work starts, with room for two signals, so a
	// second Ctrl-C pressed in quick succession is never dropped.
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, interrupt.Watchable()...)

	defer signal.Stop(sigs)

	finished := make(chan struct{})
	defer close(finished)

	go interrupt.Watch(sigs, cancel, finished, log, os.Exit)

	reg := provider.NewRegistry()
	reg.MustRegister(azure.New(log))
	reg.MustRegister(hetzner.New(log))

	err := cli.Execute(ctx, reg, log, &levelVar)

	if interrupt.ShouldReport(ctx, err) {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}

	return interrupt.ExitCode(ctx, err)
}
