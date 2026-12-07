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
	"syscall"

	"github.com/plombardi89/codebox/internal/cli"
	"github.com/plombardi89/codebox/internal/interrupt"
	"github.com/plombardi89/codebox/internal/logging"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/provider/podman"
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

	catchSIGPIPE()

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
	reg.MustRegister(podman.New(log))

	err := cli.Execute(ctx, reg, log, &levelVar)

	if interrupt.ShouldReport(ctx, err) {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}

	return interrupt.ExitCode(ctx, err)
}

// catchSIGPIPE makes a write to a closed pipe fail with EPIPE rather than
// kill the process.
//
// A Go program dies of SIGPIPE when it writes to a stdout or stderr whose
// reader has gone away -- 'codebox firewall allow --ttl 1h | head -1' once
// head exits. Dying skips what codebox does on its way out, such as revoking
// that --ttl grant, or saving the IDs of the resources 'up' created. With the
// signal caught, the write returns EPIPE and the command unwinds as it does
// for any other error.
//
// The signal is caught rather than ignored: an ignored signal stays ignored
// in every program codebox runs -- ssh, mutagen, opencode -- while a caught
// one reverts to its default when they start.
func catchSIGPIPE() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
}
