package interrupt_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/interrupt"
)

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestWatch_FirstSignalCancelsWithItsCause(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	ch := make(chan os.Signal, 2)
	done := make(chan struct{})

	defer close(done)

	go interrupt.Watch(ch, cancel, done, discard(), func(int) { t.Error("forced exit after one signal") })

	ch <- syscall.SIGTERM

	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("context was not cancelled by the signal")
	}

	var sig *interrupt.SignalError
	if !errors.As(context.Cause(ctx), &sig) || sig.Signal != syscall.SIGTERM {
		t.Errorf("cause = %v, want a SignalError for SIGTERM", context.Cause(ctx))
	}
}

func TestWatch_SecondSignalForcesExit(t *testing.T) {
	t.Parallel()

	_, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	ch := make(chan os.Signal, 2)
	done := make(chan struct{})
	exited := make(chan int, 1)

	defer close(done)

	// Both signals are queued before the watcher runs, as when Ctrl-C is
	// pressed twice in quick succession.
	ch <- os.Interrupt

	ch <- os.Interrupt

	go interrupt.Watch(ch, cancel, done, discard(), func(code int) { exited <- code })

	select {
	case code := <-exited:
		if code != 130 {
			t.Errorf("forced exit code = %d, want 130", code)
		}
	case <-time.After(time.Second):
		t.Fatal("second signal did not force an exit")
	}
}

func TestWatch_ReturnsWhenTheCommandFinishes(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	done := make(chan struct{})
	returned := make(chan struct{})

	go func() {
		interrupt.Watch(make(chan os.Signal), cancel, done, discard(), func(int) {})
		close(returned)
	}()

	close(done)

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("Watch did not return after the command finished")
	}

	if ctx.Err() != nil {
		t.Error("finishing normally cancelled the context")
	}
}

func TestExitCode(t *testing.T) {
	t.Parallel()

	failure := errors.New("cloud API rejected the request")

	cancelledBy := func(sig os.Signal) context.Context {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(&interrupt.SignalError{Signal: sig})

		return ctx
	}

	tests := []struct {
		name string
		ctx  context.Context
		err  error
		want int
	}{
		{"success", context.Background(), nil, 0},
		{"failure", context.Background(), failure, 1},
		{"SIGINT", cancelledBy(os.Interrupt), context.Canceled, 130},
		{"SIGTERM", cancelledBy(syscall.SIGTERM), context.Canceled, 143},
		{"SIGHUP", cancelledBy(syscall.SIGHUP), context.Canceled, 129},
		{"failure after an interrupt", cancelledBy(os.Interrupt), failure, 130},
		{"success after an interrupt", cancelledBy(os.Interrupt), nil, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := interrupt.ExitCode(tt.ctx, tt.err); got != tt.want {
				t.Errorf("ExitCode = %d, want %d", got, tt.want)
			}
		})
	}
}

// TestShouldReport guards the case that used to leave a box exposed without
// a word: after Ctrl-C ended a 'firewall allow --ttl', a failed revoke was
// swallowed because the context had been cancelled.
func TestShouldReport(t *testing.T) {
	t.Parallel()

	interrupted, cancel := context.WithCancelCause(context.Background())
	cancel(&interrupt.SignalError{Signal: os.Interrupt})

	revokeFailed := errors.New("could not revoke SSH access; the box is still exposed")

	tests := []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"nil", interrupted, nil, false},
		{"bare cancellation", interrupted, context.Canceled, false},
		{"wrapped cancellation", interrupted, fmt.Errorf("bringing up box: %w", context.Canceled), false},
		{"failure after an interrupt", interrupted, revokeFailed, true},
		{"timeout", interrupted, context.DeadlineExceeded, true},
		{
			// An interrupted allow joined with a failed revoke: the revoke
			// failure must not be hidden by the cancellation beside it.
			"cancellation joined with a failure", interrupted,
			errors.Join(fmt.Errorf("allowing SSH: %w", context.Canceled), revokeFailed), true,
		},
		{
			"only cancellations joined", interrupted,
			errors.Join(context.Canceled, fmt.Errorf("x: %w", context.Canceled)), false,
		},
		{
			// With no signal, nothing explains a cancellation; say so.
			"cancellation without a signal", context.Background(), context.Canceled, true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := interrupt.ShouldReport(tt.ctx, tt.err); got != tt.want {
				t.Errorf("ShouldReport(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

// TestWatchable_LeavesIgnoredSignalsAlone covers 'nohup codebox ...': nohup
// ignores SIGHUP, and handling it anyway cancelled the command when the
// terminal closed.
func TestWatchable_LeavesIgnoredSignalsAlone(t *testing.T) {
	signal.Ignore(syscall.SIGHUP)
	t.Cleanup(func() { signal.Reset(syscall.SIGHUP) })

	for _, s := range interrupt.Watchable() {
		if s == syscall.SIGHUP {
			t.Fatal("an ignored SIGHUP would be handled")
		}
	}

	// Every other signal is kept, unless the test process itself was
	// started with it ignored, as a background job in a script may be.
	for _, s := range interrupt.Signals {
		if s != syscall.SIGHUP && !signal.Ignored(s) && !slices.Contains(interrupt.Watchable(), s) {
			t.Errorf("Watchable() = %v, want %v kept", interrupt.Watchable(), s)
		}
	}
}

// TestWatchable_InheritedIgnore is the real nohup case: SIGHUP ignored when
// the process starts, rather than by the process itself.
func TestWatchable_InheritedIgnore(t *testing.T) {
	if os.Getenv("CODEBOX_WATCHABLE_CHILD") == "1" {
		for _, s := range interrupt.Watchable() {
			if s == syscall.SIGHUP {
				fmt.Print("SIGHUP watched")
				os.Exit(1)
			}
		}

		fmt.Print("SIGHUP left alone")
		os.Exit(0)
	}

	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh to start the child with SIGHUP ignored")
	}

	// trap '' sets the disposition to ignored, which exec preserves.
	cmd := exec.CommandContext(t.Context(), sh, "-c", `trap '' HUP; exec "$0" -test.run='^TestWatchable_InheritedIgnore$'`, os.Args[0])

	cmd.Env = append(os.Environ(), "CODEBOX_WATCHABLE_CHILD=1")

	out, err := cmd.Output()
	if err != nil || string(out) != "SIGHUP left alone" {
		t.Errorf("child: %q, %v; want SIGHUP left alone when inherited as ignored", out, err)
	}
}
