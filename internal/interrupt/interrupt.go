// Package interrupt turns process signals into context cancellation and
// conventional exit codes.
//
// The first signal cancels the command's context, so in-flight work can
// unwind and persist state. A second signal means the user wants out now.
package interrupt

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// Signals are the signals a codebox command treats as a request to stop.
//
// SIGHUP is included because closing the terminal must unwind the same way
// Ctrl-C does: otherwise an 'up' loses the resource IDs it has not yet saved,
// and a 'firewall allow --ttl' never revokes its grant.
var Signals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}

// SignalError is the cancellation cause recorded when a signal arrives.
type SignalError struct {
	Signal os.Signal
}

func (e *SignalError) Error() string {
	return e.Signal.String() + " received"
}

// ExitCode returns the shell convention for death by a signal: 128 plus the
// signal number, e.g. 130 for SIGINT and 143 for SIGTERM.
func (e *SignalError) ExitCode() int {
	if s, ok := e.Signal.(syscall.Signal); ok {
		return 128 + int(s)
	}

	return 128 + int(syscall.SIGINT)
}

// Watch relays signals from ch until done is closed.
//
// The first signal cancels the context through cancel with a *SignalError
// cause. A second signal calls forceExit with that signal's exit code.
//
// ch must be registered with signal.Notify before the command starts, so a
// second signal sent quickly is never lost.
func Watch(
	ch <-chan os.Signal, cancel context.CancelCauseFunc, done <-chan struct{},
	log *slog.Logger, forceExit func(code int),
) {
	var first os.Signal

	select {
	case <-done:
		return
	case first = <-ch:
	}

	cancel(&SignalError{Signal: first})

	log.Warn("interrupted, cleaning up; press Ctrl-C again to exit immediately", "signal", first.String())

	select {
	case <-done:
		return
	case second := <-ch:
		log.Warn("forced exit; cloud resources may have been left behind")
		forceExit((&SignalError{Signal: second}).ExitCode())
	}
}

// ExitCode maps a command's result to a process exit code. ctx is the
// command's root context.
func ExitCode(ctx context.Context, err error) int {
	if err == nil {
		return 0
	}

	var sig *SignalError
	if errors.As(context.Cause(ctx), &sig) {
		return sig.ExitCode()
	}

	return 1
}

// ShouldReport reports whether a command's error should be shown to the user.
// ctx is the command's root context.
//
// A bare cancellation caused by a signal is noise: the interrupt has already
// been announced. Anything else is shown, even after an interrupt -- work
// that runs then on purpose, such as revoking a temporary firewall grant or
// saving state, reports its own failures, and those must never be swallowed.
// That holds for errors joined with a cancellation too: such an error is
// hidden only if every error in it is a cancellation.
func ShouldReport(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}

	var sig *SignalError
	if !errors.As(context.Cause(ctx), &sig) {
		return true
	}

	return !onlyCancellation(err)
}

// onlyCancellation reports whether every error in err's tree bottoms out in
// context.Canceled.
func onlyCancellation(err error) bool {
	if err == context.Canceled { //nolint:errorlint // Comparing the leaf itself; the tree is walked below.
		return true
	}

	switch e := err.(type) { //nolint:errorlint // Walking the tree by hand to inspect every branch.
	case interface{ Unwrap() []error }:
		errs := e.Unwrap()
		if len(errs) == 0 {
			return false
		}

		for _, inner := range errs {
			if !onlyCancellation(inner) {
				return false
			}
		}

		return true

	case interface{ Unwrap() error }:
		inner := e.Unwrap()

		return inner != nil && onlyCancellation(inner)

	default:
		return false
	}
}

// Watchable returns the signals from Signals that this process should
// handle. A signal the process was started with ignored -- as nohup ignores
// SIGHUP -- stays ignored: handling it would cancel a command the user
// deliberately detached from the terminal.
func Watchable() []os.Signal {
	var out []os.Signal

	for _, s := range Signals {
		if !signal.Ignored(s) {
			out = append(out, s)
		}
	}

	return out
}
