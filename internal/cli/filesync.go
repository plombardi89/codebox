package cli

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/sshconfig"
)

// sessionAction acts on every mutagen sync session of a box.
type sessionAction func(ctx context.Context, streams mutagen.Streams, boxName string, log *slog.Logger) error

func newFileSyncCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "filesync",
		Short: "Manage file sync sessions with a codebox",
	}

	cmd.AddCommand(
		newFileSyncStartCmd(dataDir, log),
		newFileSyncLsCmd(dataDir, log),
	)

	for _, c := range []struct {
		use, short, verb string
		act              sessionAction
	}{
		{"stop", "Stop all file sync sessions for a codebox", "Stopped", mutagen.StopSessions},
		{"pause", "Pause all file sync sessions for a codebox", "Paused", mutagen.PauseSessions},
		{"resume", "Resume all file sync sessions for a codebox", "Resumed", mutagen.ResumeSessions},
	} {
		cmd.AddCommand(&cobra.Command{
			Use:               c.use + " <name>",
			Short:             c.short,
			Args:              withBoxName(cobra.ExactArgs(1)),
			ValidArgsFunction: completeBoxNames(dataDir, log),
			RunE: func(cmd *cobra.Command, args []string) error {
				return runFileSyncAction(cmd, args[0], *dataDir, c.verb, c.act, log)
			},
		})
	}

	return cmd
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

	st, err := loadRunningBox(dataDir, name)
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

// runFileSyncAction applies act to every sync session of a box and reports
// it with verb.
func runFileSyncAction(
	cmd *cobra.Command, name, dataDir, verb string, act sessionAction, log *slog.Logger,
) error {
	if err := mutagen.EnsureInstalled(); err != nil {
		return err
	}

	// mutagen exits 0 when a label selector matches nothing, so a mistyped
	// name would otherwise be reported as a success.
	if _, err := loadBoxByName(dataDir, name); err != nil {
		return err
	}

	if err := act(cmd.Context(), cmdStreams(cmd), name, log); err != nil {
		return err
	}

	_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s sync sessions for %s\n", verb, name)

	return err
}

func newFileSyncLsCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:               "ls [<name>]",
		Aliases:           []string{"status"},
		Short:             "List file sync sessions and their status",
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

	var name string

	if len(args) > 0 {
		name = args[0]

		if _, err := loadBoxByName(dataDir, name); err != nil {
			return err
		}
	}

	return mutagen.ListSessions(cmd.Context(), cmdStreams(cmd), name, log)
}
