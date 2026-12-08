package cli

import (
	"context"
	"fmt"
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
		offline bool
		timeout time.Duration
	)

	// Resolved eagerly so --help still works without $HOME. The failure is
	// reported from PersistentPreRunE, so that no subcommand runs with an
	// empty data directory.
	defaultDataDir, dataDirErr := defaultDataDirectory()

	rootCmd := &cobra.Command{
		Use:   "codebox",
		Short: "Manage remote development environments",
		Long: "codebox manages remote development VMs on Hetzner Cloud or Azure.\n\n" +
			"Each box is a Fedora VM provisioned with cloud-init and reachable over SSH,\n" +
			"with its own key pair and local state under the data directory.",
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
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")
	rootCmd.PersistentFlags().DurationVar(&timeout, "timeout", 0,
		"abort if the command runs longer than this duration (0 means no limit)")
	rootCmd.PersistentFlags().BoolVar(&offline, "offline", false,
		"with state shared between machines, go on with this machine's copy when the repository cannot be "+
			"reached; what the command changes is sent by a later one")

	rootCmd.AddCommand(
		newUpCmd(reg, &dataDir, log),
		newDownCmd(reg, &dataDir, log),
		newRmCmd(reg, &dataDir, log),
		newSSHCmd(reg, &dataDir, log),
		newOpenCodeCmd(reg, &dataDir, log),
		newFileSyncCmd(&dataDir, log),
		newFirewallCmd(reg, &dataDir, log),
		newAuthCmd(reg, &dataDir, log),
		newLsCmd(reg, &dataDir, log),
		newStateCmd(&dataDir, &offline, log),
	)

	withSharedState(rootCmd, &dataDir, &offline, log)

	return rootCmd
}

// defaultDataDirectory resolves the default location for codebox state.
//
// It does not fall back to the working directory when $HOME is unset: that
// would scatter SSH private keys into whatever directory the user is in, and
// make `codebox ls` list different boxes depending on where it runs.
func defaultDataDirectory() (string, error) {
	if dir := os.Getenv("CODEBOX_DATA_DIR"); dir != "" {
		return dir, nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf(
			"cannot determine the home directory (%w); "+
				"set CODEBOX_DATA_DIR or pass --data-dir to choose where codebox stores state and SSH keys", err,
		)
	}

	return filepath.Join(home, ".codebox"), nil
}

// Execute builds the command tree with the given registry and logger and runs
// it, returning any error rather than exiting, so the caller controls the
// process exit code.
func Execute(ctx context.Context, reg *provider.Registry, log *slog.Logger, levelVar *slog.LevelVar) error {
	// contextcheck: the context is threaded through cobra via ExecuteContext
	// and reaches every RunE as cmd.Context(); it is not dropped.
	return NewRootCommand(reg, log, levelVar).ExecuteContext(ctx) //nolint:contextcheck // See note above.
}
