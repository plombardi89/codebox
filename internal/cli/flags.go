package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/mutagen"
)

// getFlag reads a string flag, wrapping any lookup failure with the flag name.
func getFlag(cmd *cobra.Command, name string) (string, error) {
	v, err := cmd.Flags().GetString(name)
	if err != nil {
		return "", fmt.Errorf("reading --%s flag: %w", name, err)
	}

	return v, nil
}

// getBoolFlag reads a bool flag, wrapping any lookup failure with the flag name.
func getBoolFlag(cmd *cobra.Command, name string) (bool, error) {
	v, err := cmd.Flags().GetBool(name)
	if err != nil {
		return false, fmt.Errorf("reading --%s flag: %w", name, err)
	}

	return v, nil
}

// waitTimeout resolves the --wait flag to a duration, where zero means "do not
// wait".
//
// Any zero-valued duration disables waiting. An earlier implementation
// compared the raw string against "0" and "0s" only, so `--wait 0m` fell
// through as a zero timeout and then failed immediately with the confusing
// "SSH not ready after 0s".
func waitTimeout(cmd *cobra.Command) (time.Duration, error) {
	raw, err := getFlag(cmd, "wait")
	if err != nil {
		return 0, err
	}

	raw = strings.TrimSpace(raw)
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
