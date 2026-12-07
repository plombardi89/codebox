package cli

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/boxname"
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

// TestBoxNameValidation_RejectsDangerousNames sends a path-traversal name to
// every command that takes a box name. The name reaches os.RemoveAll, a root
// cloud-init shell command and the user's SSH config, so the argument parser
// must refuse it before any command logic runs.
func TestBoxNameValidation_RejectsDangerousNames(t *testing.T) {
	t.Parallel()

	const attack = "../x"

	want := boxname.Validate(attack).Error()

	var walk func(c *cobra.Command)

	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}

		if !strings.Contains(c.Use, "<name>") {
			return
		}

		path := strings.Fields(c.CommandPath())[1:]
		args := append(path, attack)

		// Fill any further required arguments, such as filesync start's paths.
		for _, f := range strings.Fields(c.Use)[2:] {
			if strings.HasPrefix(f, "<") {
				args = append(args, "x:/y")
			}
		}

		t.Run(strings.Join(path, " "), func(t *testing.T) {
			t.Parallel()

			root := newTestRoot(t)
			root.SetArgs(args)

			if err := root.ExecuteContext(context.Background()); err == nil || err.Error() != want {
				t.Errorf("%v: error = %v, want the name refused", args, err)
			}
		})
	}

	walk(newTestRoot(t))
}

func TestWithBoxName_AllowsNoArgsWhenOptional(t *testing.T) {
	t.Parallel()

	// `filesync ls` takes an optional name; absent args must be accepted.
	validator := withBoxName(cobra.MaximumNArgs(1))

	if err := validator(&cobra.Command{}, []string{}); err != nil {
		t.Errorf("expected zero args to be allowed, got: %v", err)
	}
}

// TestRootCommand_Context: the caller's context reaches every subcommand, so
// an interrupt stops its work, and --timeout bounds it without losing the
// caller's context.
func TestRootCommand_Context(t *testing.T) {
	t.Parallel()

	type ctxKey struct{}

	for name, tt := range map[string]struct {
		args         []string
		cancelled    bool
		wantDeadline bool
	}{
		"no timeout": {},
		"--timeout":  {args: []string{"--timeout", "30s"}, wantDeadline: true},
		"cancelled":  {cancelled: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := newTestRoot(t)

			var got context.Context

			root.AddCommand(&cobra.Command{
				Use:  "probe",
				Args: cobra.NoArgs,
				RunE: func(cmd *cobra.Command, _ []string) error {
					got = cmd.Context()
					return nil
				},
			})
			root.SetArgs(append([]string{"probe"}, tt.args...))

			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "caller"))
			defer cancel()

			if tt.cancelled {
				cancel()
			}

			if err := root.ExecuteContext(ctx); err != nil {
				t.Fatalf("execute: %v", err)
			}

			if got.Value(ctxKey{}) != "caller" {
				t.Error("the subcommand's context does not derive from the caller's")
			}

			if _, ok := got.Deadline(); ok != tt.wantDeadline {
				t.Errorf("deadline set = %v, want %v", ok, tt.wantDeadline)
			}

			if cancelled := got.Err() != nil; cancelled != tt.cancelled {
				t.Errorf("subcommand context cancelled = %v, want %v", cancelled, tt.cancelled)
			}
		})
	}
}
