package cli

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/provider"
)

// newTestRoot builds a root command wired to a discarding logger, with output
// redirected away from the test runner's streams.
func newTestRoot(t *testing.T) *cobra.Command {
	t.Helper()

	levelVar := new(slog.LevelVar)
	log := slog.New(slog.DiscardHandler)

	root := NewRootCommand(provider.NewRegistry(), log, levelVar)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)

	return root
}

// TestRootCommand_SilencesUsageOnRuntimeError covers a noisy failure mode:
// without SilenceUsage/SilenceErrors, a cloud API failure printed the error,
// then the entire usage block, then the error again.
func TestRootCommand_SilencesUsageOnRuntimeError(t *testing.T) {
	t.Parallel()

	root := newTestRoot(t)

	if !root.SilenceUsage {
		t.Error("SilenceUsage = false; a runtime error will dump the full usage block")
	}

	if !root.SilenceErrors {
		t.Error("SilenceErrors = false; the error will be printed twice")
	}
}

// TestBoxNameValidation_RejectsDangerousNames verifies that validation is
// wired into the argument parser, so a malicious name never reaches command
// logic. The name reaches os.RemoveAll, a root cloud-init shell command, and
// the user's SSH config.
func TestBoxNameValidation_RejectsDangerousNames(t *testing.T) {
	t.Parallel()

	commands := []string{"up", "down", "ssh", "opencode"}
	attacks := []string{"../..", "../../etc", "BAD NAME", "x'; reboot; '", "-rf", ""}

	for _, cmdName := range commands {
		for _, attack := range attacks {
			t.Run(cmdName+"/"+attack, func(t *testing.T) {
				t.Parallel()

				root := newTestRoot(t)
				root.SetArgs([]string{cmdName, attack})

				if err := root.ExecuteContext(context.Background()); err == nil {
					t.Errorf("%s %q was accepted; want a validation error", cmdName, attack)
				}
			})
		}
	}
}

// TestBoxNameValidation_AcceptsValidNames guards against over-eager
// validation rejecting ordinary names.
func TestBoxNameValidation_AcceptsValidNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"mybox", "my-box", "box1", "a"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := newTestRoot(t)
			// A nonexistent data dir makes this fail during execution, but it
			// must get past argument validation first.
			root.SetArgs([]string{"ssh", name, "--data-dir", t.TempDir()})

			err := root.ExecuteContext(context.Background())
			if err == nil {
				return
			}

			if strings.Contains(err.Error(), "is invalid") {
				t.Errorf("valid name %q was rejected by validation: %v", name, err)
			}
		})
	}
}

func TestWithBoxName_DelegatesToWrappedValidator(t *testing.T) {
	t.Parallel()

	validator := withBoxName(cobra.ExactArgs(1))

	// Wrong arity must still be reported by the wrapped validator.
	if err := validator(&cobra.Command{}, []string{}); err == nil {
		t.Error("expected an arity error for zero args")
	}

	if err := validator(&cobra.Command{}, []string{"a", "b"}); err == nil {
		t.Error("expected an arity error for two args")
	}

	if err := validator(&cobra.Command{}, []string{"good"}); err != nil {
		t.Errorf("valid single arg rejected: %v", err)
	}
}

func TestWithBoxName_AllowsNoArgsWhenOptional(t *testing.T) {
	t.Parallel()

	// `filesync ls` takes an optional name; absent args must be accepted.
	validator := withBoxName(cobra.MaximumNArgs(1))

	if err := validator(&cobra.Command{}, []string{}); err != nil {
		t.Errorf("expected zero args to be allowed, got: %v", err)
	}
}

func TestRootCommand_HasVersion(t *testing.T) {
	t.Parallel()

	root := newTestRoot(t)

	if root.Version == "" {
		t.Fatal("root command has no Version; builds are unidentifiable")
	}

	if !strings.Contains(root.Version, "codebox") {
		t.Errorf("Version = %q, want it to mention codebox", root.Version)
	}
}

// TestRootCommand_TimeoutFlagAppliesDeadline verifies that --timeout actually
// reaches the command context rather than being parsed and ignored.
func TestRootCommand_TimeoutFlagAppliesDeadline(t *testing.T) {
	t.Parallel()

	root := newTestRoot(t)

	var gotDeadline bool

	probe := &cobra.Command{
		Use:  "probe",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, gotDeadline = cmd.Context().Deadline()
			return nil
		},
	}
	root.AddCommand(probe)

	root.SetArgs([]string{"probe", "--timeout", "30s"})

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if !gotDeadline {
		t.Error("--timeout did not install a deadline on the command context")
	}
}

// TestRootCommand_NoTimeoutMeansNoDeadline confirms the default is unbounded.
func TestRootCommand_NoTimeoutMeansNoDeadline(t *testing.T) {
	t.Parallel()

	root := newTestRoot(t)

	var gotDeadline bool

	probe := &cobra.Command{
		Use:  "probe",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, gotDeadline = cmd.Context().Deadline()
			return nil
		},
	}
	root.AddCommand(probe)

	root.SetArgs([]string{"probe"})

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if gotDeadline {
		t.Error("a deadline was set even though --timeout was not passed")
	}
}

// TestRootCommand_ContextReachesSubcommands is the regression test for the
// root cause of unsafe Ctrl-C: the tree used Execute() rather than
// ExecuteContext(), so cmd.Context() was always context.Background() and every
// cancellation check in the codebase was dead code.
func TestRootCommand_ContextReachesSubcommands(t *testing.T) {
	t.Parallel()

	root := newTestRoot(t)

	type ctxKey string

	const key ctxKey = "marker"

	var got any

	probe := &cobra.Command{
		Use:  "probe",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			got = cmd.Context().Value(key)
			return nil
		},
	}
	root.AddCommand(probe)

	root.SetArgs([]string{"probe"})

	ctx := context.WithValue(context.Background(), key, "reached")
	if err := root.ExecuteContext(ctx); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if got != "reached" {
		t.Error("the caller's context did not reach the subcommand; cancellation would be ignored")
	}
}

// TestRootCommand_CancelledContextStopsCommand confirms an interrupt actually
// aborts work rather than being observed too late to matter.
func TestRootCommand_CancelledContextStopsCommand(t *testing.T) {
	t.Parallel()

	root := newTestRoot(t)

	probe := &cobra.Command{
		Use:  "probe",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			select {
			case <-cmd.Context().Done():
				return cmd.Context().Err()
			case <-time.After(5 * time.Second):
				return nil
			}
		},
	}
	root.AddCommand(probe)

	root.SetArgs([]string{"probe"})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := root.ExecuteContext(ctx); err == nil {
		t.Error("a cancelled context did not abort the command")
	}
}
