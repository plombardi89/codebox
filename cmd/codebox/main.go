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
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/plombardi89/codebox/internal/cli"
	"github.com/plombardi89/codebox/internal/logging"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
)

// Exit codes. Distinguishing interruption from failure lets scripts and CI
// tell "the user pressed Ctrl-C" apart from "the cloud API rejected this".
const (
	exitOK          = 0
	exitFailure     = 1
	exitInterrupted = 130 // 128 + SIGINT, the shell convention.
)

func main() {
	os.Exit(run())
}

func run() int {
	var levelVar slog.LevelVar

	levelVar.Set(slog.LevelInfo)

	log := logging.New(&levelVar)

	// A cancellable root context is what makes Ctrl-C safe. Without it every
	// ctx.Err() check and exec.CommandContext in the tree is inert, and an
	// interrupt during `up` kills the process between creating a VM and
	// recording it, leaving a billed instance that codebox can no longer see.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// stop() also cancels ctx, so the watchdog cannot use ctx.Done() alone to
	// detect a signal. finished is closed first (defers run last-in-first-out)
	// and tells it that this was an ordinary exit.
	finished := make(chan struct{})
	defer close(finished)

	// The first signal cancels the context so in-flight work can unwind and
	// persist state. A second signal means the user wants out now.
	go watchForForcedExit(ctx, finished, log)

	reg := provider.NewRegistry()
	reg.MustRegister(azure.New(log))
	reg.MustRegister(hetzner.New(log))

	if err := cli.Execute(ctx, reg, log, &levelVar); err != nil {
		// A cancelled context means the user interrupted us; the signal
		// handler has already explained what is happening.
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return exitInterrupted
		}

		fmt.Fprintln(os.Stderr, "Error:", err)

		return exitFailure
	}

	return exitOK
}

// watchForForcedExit turns a second interrupt into an immediate exit, so a
// user is never trapped waiting on a slow cloud API. It returns quietly when
// the command finishes normally.
func watchForForcedExit(ctx context.Context, finished <-chan struct{}, log *slog.Logger) {
	select {
	case <-finished:
		return
	case <-ctx.Done():
	}

	log.Warn("interrupted, cleaning up; press Ctrl-C again to exit immediately")

	forced := make(chan os.Signal, 1)
	signal.Notify(forced, os.Interrupt, syscall.SIGTERM)

	select {
	case <-finished:
		return
	case <-forced:
	}

	log.Warn("forced exit; cloud resources may have been left behind")
	os.Exit(exitInterrupted)
}
