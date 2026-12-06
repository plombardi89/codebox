//go:build unix

// codebox targets Unix-like systems (Linux and macOS).
//
// The constraint is on the binary rather than on individual files so that an
// unsupported platform fails with a single clear "build constraints exclude
// all Go files" error, instead of a cascade of undefined symbols from the
// packages that use syscall.Exec, SysProcAttr.Setpgid and flock.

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

	// A cancellable root context is what makes Ctrl-C safe. Without it every
	// ctx.Err() check and exec.CommandContext in the tree is inert, and an
	// interrupt during `up` kills the process between creating a VM and
	// recording it, leaving a billed instance that codebox can no longer see.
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

	// Print everything except a bare cancellation. The interrupt itself has
	// already been announced, but work that deliberately runs after it --
	// revoking a temporary firewall grant, saving state -- must be able to
	// report a failure; it used to be swallowed along with the cancellation.
	if interrupt.ShouldReport(ctx, err) {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}

	return interrupt.ExitCode(ctx, err)
}
