package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/version"
)

// NewRootCommand builds and returns the fully-assembled CLI command tree.
// The caller is responsible for registering providers in reg before executing
// the returned command.
func NewRootCommand(reg *provider.Registry, log *slog.Logger, levelVar *slog.LevelVar) *cobra.Command {
	var (
		dataDir string
		verbose bool
		timeout time.Duration
	)

	// Resolved eagerly so --help still works without $HOME. The failure is
	// reported from PersistentPreRunE, so that no subcommand runs with an
	// empty data directory.
	defaultDataDir, dataDirErr := defaultDataDirectory()

	rootCmd := &cobra.Command{
		Use:   "codebox",
		Short: "Manage remote development environments",
		Long: "codebox manages development boxes: Fedora VMs on Hetzner Cloud or Azure, or\n" +
			"podman containers on this machine.\n\n" +
			"Each box joins your tailnet, and is reached there alone, with Tailscale SSH.\n" +
			"codebox keeps no record of a box: its provider's labels on its resources, and\n" +
			"the tailnet, say what it is, so every machine with the same credentials sees\n" +
			"the same boxes.",
		Version: version.Get().String(),
		// Runtime failures are reported by the caller. Without these, cobra
		// prints the error itself and then dumps the full usage block, which
		// is noise when the flags were fine and the cloud API simply failed.
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if verbose {
				levelVar.Set(slog.LevelDebug)
			}

			// Only an explicit --data-dir can rescue an unresolvable default.
			if dataDirErr != nil && !cmd.Flags().Changed("data-dir") {
				return dataDirErr
			}

			if timeout > 0 {
				parent := cmd.Context()

				ctx, cancel := context.WithTimeout(parent, timeout)
				cmd.SetContext(ctx)

				// The derived context has to outlive this hook, so cancel
				// cannot be deferred here. Registering it against the parent
				// releases the timer when the process context finishes.
				context.AfterFunc(parent, cancel)
			}

			return nil
		},
	}

	// Print the version block verbatim rather than cobra's default
	// "codebox version <x>" single line.
	rootCmd.SetVersionTemplate("{{.Version}}")

	rootCmd.PersistentFlags().StringVar(&dataDir, "data-dir", defaultDataDir, "path to codebox data directory")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "show timestamped diagnostics instead of interactive progress")
	rootCmd.PersistentFlags().DurationVar(&timeout, "timeout", 0,
		"abort if the command runs longer than this duration (0 means no limit)")

	rootCmd.AddCommand(
		newUpCmd(reg, &dataDir, log),
		newDownCmd(reg, &dataDir, log),
		newRmCmd(reg, &dataDir, log),
		newSSHCmd(&dataDir, log),
		newOpenCodeCmd(&dataDir, log),
		newFileSyncCmd(&dataDir, log),
		newAuthCmd(&dataDir, log),
		newLsCmd(reg, &dataDir, log),
	)

	return rootCmd
}

// defaultDataDirectory resolves the default data directory, which holds
// codebox's profiles, its ssh_config and known_hosts, and file sync's daemon.
//
// It does not fall back to the working directory when $HOME is unset: that
// would scatter codebox's files into whatever directory the user is in.
func defaultDataDirectory() (string, error) {
	if dir := os.Getenv("CODEBOX_DATA_DIR"); dir != "" {
		return dir, nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf(
			"cannot determine the home directory (%w); "+
				"set CODEBOX_DATA_DIR or pass --data-dir to choose where codebox keeps its files", err,
		)
	}

	return filepath.Join(home, ".codebox"), nil
}

// Execute builds the command tree with the given registry and logger and runs
// it, returning any error rather than exiting, so the caller controls the
// process exit code.
func Execute(ctx context.Context, reg *provider.Registry, log *slog.Logger, levelVar *slog.LevelVar, stderr io.Writer) error {
	// contextcheck: the context is threaded through cobra via ExecuteContext
	// and reaches every RunE as cmd.Context(); it is not dropped.
	root := NewRootCommand(reg, log, levelVar) //nolint:contextcheck // See note above.
	root.SetErr(stderr)

	return root.ExecuteContext(ctx)
}
