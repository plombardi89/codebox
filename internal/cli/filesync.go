package cli

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/state"
)

func newFileSyncCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "filesync",
		Short: "Manage file sync sessions with a codebox",
	}

	cmd.AddCommand(
		newFileSyncStartCmd(dataDir, log),
		newFileSyncStopCmd(dataDir, log),
		newFileSyncPauseCmd(dataDir, log),
		newFileSyncResumeCmd(dataDir, log),
		newFileSyncStatusCmd(dataDir, log),
		newFileSyncLsCmd(dataDir, log),
	)

	return cmd
}

// loadBoxForSync is a helper that loads box state and verifies the box is
// running. It returns the loaded state or an error.
func loadBoxForSync(dataDir, name string) (*state.Box, error) {
	return loadRunningBox(dataDir, name)
}

// stopSyncSessions terminates a box's file sync sessions, best effort: left
// running, they retry against a host that is stopped or gone.
func stopSyncSessions(cmd *cobra.Command, name string, log *slog.Logger) {
	if mutagen.EnsureInstalled() != nil {
		return
	}

	if err := mutagen.StopSessions(cmd.Context(), cmdStreams(cmd), name, log); err != nil {
		log.Warn("could not terminate file sync sessions; they may keep retrying", "error", err)
	}
}

func newFileSyncStartCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:               "start <name> <local>:<remote> [<local>:<remote> ...]",
		Short:             "Start file sync sessions between local and remote paths",
		Args:              withBoxName(cobra.MinimumNArgs(2)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileSyncStart(cmd, args, *dataDir, log)
		},
	}

	cmd.Flags().String("mode", mutagen.DefaultSyncMode,
		"mutagen sync mode: two-way-safe, two-way-resolved, one-way-safe or one-way-replica")

	return cmd
}

func runFileSyncStart(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	name := args[0]
	pathArgs := args[1:]

	if err := mutagen.EnsureInstalled(); err != nil {
		return err
	}

	st, err := loadBoxForSync(dataDir, name)
	if err != nil {
		return err
	}

	// The mode is mutagen's to judge: an unknown one fails the first
	// 'mutagen sync create', before any session exists.
	mode := stringFlag(cmd, "mode")

	// Parse and check every path pair before creating any session. Validation
	// used to happen inside the creation loop, so a typo in the last argument
	// was only discovered after earlier sessions were already running, and the
	// user had to clean them up by hand.
	pairs, err := parsePathPairs(pathArgs)
	if err != nil {
		return err
	}

	// Ensure the SSH config is set up so mutagen's ssh can reach the box.
	if err := sshconfig.EnsureInclude(dataDir); err != nil {
		return fmt.Errorf("setting up SSH config include: %w", err)
	}

	if err := sshconfig.WriteBoxEntry(dataDir, name, st.Host(), st.SSHPort); err != nil {
		return fmt.Errorf("writing SSH config entry: %w", err)
	}

	hostAlias := sshconfig.HostAlias(name)
	out := cmd.OutOrStdout()

	for i, pair := range pairs {
		opts := mutagen.CreateOpts{
			BoxName:    name,
			LocalPath:  pair.local,
			RemotePath: pair.remote,
			HostAlias:  hostAlias,
			SyncMode:   mode,
		}

		if _, err := fmt.Fprintf(out, "Starting sync: %s -> %s\n", pair.local, pair.remote); err != nil {
			return err
		}

		if err := mutagen.CreateSession(cmd.Context(), cmdStreams(cmd), opts, log); err != nil {
			// Report what is already running so the user knows the state
			// they have been left in.
			if i > 0 {
				log.Warn("some sync sessions were already created; stop them with 'codebox filesync stop'",
					"box", name, "created", i)
			}

			return fmt.Errorf("creating sync session for %s: %w", pathArgs[i], err)
		}
	}

	_, err = fmt.Fprintf(out, "Started %d sync session(s) for %s\n", len(pairs), name)

	return err
}

// pathPair is a validated local:remote sync pair.
type pathPair struct {
	local  string
	remote string
}

// parsePathPairs parses every argument up front.
//
// Whether a local path exists is mutagen's to report: it does so at once,
// naming the path.
func parsePathPairs(args []string) ([]pathPair, error) {
	pairs := make([]pathPair, 0, len(args))

	for _, arg := range args {
		local, remote, err := mutagen.ParsePathPair(arg)
		if err != nil {
			return nil, err
		}

		// A relative remote path silently resolves against the remote $HOME,
		// which is rarely what the user means.
		if !strings.HasPrefix(remote, "/") {
			return nil, fmt.Errorf("remote path %q in %q must be absolute", remote, arg)
		}

		pairs = append(pairs, pathPair{local: local, remote: remote})
	}

	return pairs, nil
}

func newFileSyncStopCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:               "stop <name>",
		Short:             "Stop all file sync sessions for a codebox",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileSyncStop(cmd, args, *dataDir, log)
		},
	}
}

func runFileSyncStop(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	name := args[0]

	if err := mutagen.EnsureInstalled(); err != nil {
		return err
	}

	// Verify the box exists. mutagen exits 0 when a label selector matches
	// nothing, so without this a typo'd name reported cheerful success.
	if _, err := loadBoxByName(dataDir, name); err != nil {
		return err
	}

	if err := mutagen.StopSessions(cmd.Context(), cmdStreams(cmd), name, log); err != nil {
		return fmt.Errorf("stopping sync sessions: %w", err)
	}

	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Stopped sync sessions for %s\n", name)

	return err
}

func newFileSyncPauseCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:               "pause <name>",
		Short:             "Pause all file sync sessions for a codebox",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileSyncPause(cmd, args, *dataDir, log)
		},
	}
}

func runFileSyncPause(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	name := args[0]

	if err := mutagen.EnsureInstalled(); err != nil {
		return err
	}

	// Verify the box exists. mutagen exits 0 when a label selector matches
	// nothing, so without this a typo'd name reported cheerful success.
	if _, err := loadBoxByName(dataDir, name); err != nil {
		return err
	}

	if err := mutagen.PauseSessions(cmd.Context(), cmdStreams(cmd), name, log); err != nil {
		return fmt.Errorf("pausing sync sessions: %w", err)
	}

	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Paused sync sessions for %s\n", name)

	return err
}

func newFileSyncResumeCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:               "resume <name>",
		Short:             "Resume all file sync sessions for a codebox",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileSyncResume(cmd, args, *dataDir, log)
		},
	}
}

func runFileSyncResume(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	name := args[0]

	if err := mutagen.EnsureInstalled(); err != nil {
		return err
	}

	// Verify the box exists. mutagen exits 0 when a label selector matches
	// nothing, so without this a typo'd name reported cheerful success.
	if _, err := loadBoxByName(dataDir, name); err != nil {
		return err
	}

	if err := mutagen.ResumeSessions(cmd.Context(), cmdStreams(cmd), name, log); err != nil {
		return fmt.Errorf("resuming sync sessions: %w", err)
	}

	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Resumed sync sessions for %s\n", name)

	return err
}

func newFileSyncStatusCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:               "status <name>",
		Short:             "Show sync status for a codebox",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileSyncStatus(cmd, args, *dataDir, log)
		},
	}
}

func runFileSyncStatus(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	name := args[0]

	if err := mutagen.EnsureInstalled(); err != nil {
		return err
	}

	// Verify the box exists. mutagen exits 0 when a label selector matches
	// nothing, so without this a typo'd name reported cheerful success.
	if _, err := loadBoxByName(dataDir, name); err != nil {
		return err
	}

	out, err := mutagen.StatusSession(cmd.Context(), cmdStreams(cmd), name, log)
	if err != nil {
		return fmt.Errorf("getting sync status: %w", err)
	}

	_, err = fmt.Fprint(cmd.OutOrStdout(), out)

	return err
}

func newFileSyncLsCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:               "ls [<name>]",
		Short:             "List file sync sessions",
		Args:              withBoxName(cobra.MaximumNArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileSyncLs(cmd, args, *dataDir, log)
		},
	}
}

func runFileSyncLs(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	if err := mutagen.EnsureInstalled(); err != nil {
		return err
	}

	var boxName string

	if len(args) > 0 {
		boxName = args[0]

		if _, err := loadBoxByName(dataDir, boxName); err != nil {
			return err
		}
	}

	out, err := mutagen.ListSessions(cmd.Context(), cmdStreams(cmd), boxName, log)
	if err != nil {
		return fmt.Errorf("listing sync sessions: %w", err)
	}

	_, err = fmt.Fprint(cmd.OutOrStdout(), out)

	return err
}
