package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/provider"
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

// waitTimeout resolves the --wait flag to a duration, where zero means "do not
// wait".
//
// Any zero-valued duration disables waiting. An earlier implementation
// compared the raw string against "0" and "0s" only, so `--wait 0m` fell
// through as a zero timeout and then failed immediately with the confusing
// "SSH not ready after 0s".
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
// The flag deliberately has no NoOptDefVal. With one set, pflag consumes the
// default as soon as it sees a bare --wait, so `--wait 10m` bound "5m" and
// left "10m" to be parsed as a positional argument, failing with
// "accepts 1 arg(s), received 2". That form is the one documented in the
// README, so the space-separated syntax is what must work.
func addWaitFlag(cmd *cobra.Command, defaultValue string) {
	cmd.Flags().String("wait", defaultValue,
		`wait for SSH to become ready, e.g. "30s" or "5m"; "0" disables waiting`)
}

// contextWithTimeoutDetached returns a context that carries the values of
// parent but not its cancellation, bounded by timeout.
//
// It is used for cleanup that must still run after the command context has
// been cancelled, such as revoking a firewall allowance on Ctrl-C. Without it
// the revoke call would be cancelled before it started and the box would stay
// exposed.
func contextWithTimeoutDetached(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), timeout)
}

// registerProviderFlags registers every provider's flags on cmd, so a command
// that calls a box's provider can parse its configuration.
func registerProviderFlags(cmd *cobra.Command, reg *provider.Registry) {
	for _, p := range reg.All() {
		p.RegisterFlags(cmd.Flags())
	}
}

// cmdStreams routes a child process's output through the command's writers,
// so it can be captured in tests and ordered predictably against codebox's own
// output.
func cmdStreams(cmd *cobra.Command) mutagen.Streams {
	return mutagen.Streams{Out: cmd.OutOrStdout(), ErrOut: cmd.ErrOrStderr()}
}

// writeProgress emits interstitial progress output such as the dots printed
// while polling for readiness.
//
// Write errors are deliberately discarded: failing to print a progress dot
// must not fail the operation being reported on, and the caller has no useful
// recovery. Result-carrying output uses cmd.OutOrStdout directly and does
// check its error.
func writeProgress(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...) //nolint:errcheck // See note above.
}
