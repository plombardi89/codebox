package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/terminal"
)

// mustFlag returns a flag's value from one of pflag's typed getters, which
// fail only for a flag the command never defined: a programming error.
func mustFlag[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}

	return v
}

// stringFlag returns the value of a string flag the command defines.
func stringFlag(cmd *cobra.Command, name string) string {
	return mustFlag(cmd.Flags().GetString(name))
}

// boolFlag returns the value of a bool flag the command defines.
func boolFlag(cmd *cobra.Command, name string) bool {
	return mustFlag(cmd.Flags().GetBool(name))
}

// waitTimeout resolves the --wait flag to a duration, where any zero
// duration, such as 0m, means "do not wait".
func waitTimeout(cmd *cobra.Command) (time.Duration, error) {
	raw := strings.TrimSpace(stringFlag(cmd, "wait"))
	if raw == "" {
		return 0, nil
	}

	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid --wait value %q: expected a duration such as 30s, 5m or 0 to disable: %w", raw, err)
	}

	if d < 0 {
		return 0, fmt.Errorf("invalid --wait value %q: duration must not be negative", raw)
	}

	return d, nil
}

// addWaitFlag registers the --wait flag with the given default.
//
// The flag has no NoOptDefVal: with one, pflag would take a bare --wait as
// the default, and parse the value in `--wait 10m`, the form the README
// documents, as a positional argument.
func addWaitFlag(cmd *cobra.Command, defaultValue string) {
	cmd.Flags().String("wait", defaultValue,
		`wait for SSH to become ready, e.g. "30s" or "5m"; "0" disables waiting`)
}

// addProviderFlag registers --provider, which chooses a provider by name,
// with def as its default, and its completion.
func addProviderFlag(cmd *cobra.Command, reg *provider.Registry, def, usage string) {
	cmd.Flags().String("provider", def, fmt.Sprintf("%s (one of: %s)", usage, strings.Join(reg.Names(), ", ")))

	if err := cmd.RegisterFlagCompletionFunc("provider", completeProviderNames(reg)); err != nil {
		panic(err) // Only fails if the flag is undefined, which is a programming error.
	}
}

// registerProviderFlags registers every provider's flags on cmd, so a command
// that calls a box's provider can parse its configuration.
func registerProviderFlags(cmd *cobra.Command, reg *provider.Registry) {
	for _, p := range reg.All() {
		p.RegisterFlags(cmd.Flags())
	}
}

// Announce an interactive handoff before the child takes over the terminal.
func announceSession(cmd *cobra.Command, log *slog.Logger, action, name string) {
	if log.Enabled(cmd.Context(), slog.LevelDebug) {
		log.Debug(action, "box", name)

		return
	}

	out := terminal.New(cmd.ErrOrStderr())
	writeProgress(out, "%s %s\n", action, out.Bold(name))
}

// startStep keeps animation out of verbose diagnostics even on a terminal.
func startStep(ctx context.Context, w io.Writer, log *slog.Logger, label string) func(error) {
	if log.Enabled(ctx, slog.LevelDebug) {
		log.DebugContext(ctx, label)

		return func(error) {}
	}

	return terminal.New(w).Start(label)
}

// writeProgress emits interstitial progress output.
//
// Write errors are deliberately discarded: failing to print progress
// must not fail the operation being reported on, and the caller has no useful
// recovery. Result-carrying output uses cmd.OutOrStdout directly and does
// check its error.
func writeProgress(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...) //nolint:errcheck // See note above.
}
