package cli

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/state"
)

// sessionAction acts on every mutagen sync session of a box.
type sessionAction func(d *mutagen.Daemon, ctx context.Context, box string) error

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
		{"stop", "Stop all file sync sessions for a codebox", "Stopped", (*mutagen.Daemon).StopSessions},
		{"pause", "Pause all file sync sessions for a codebox", "Paused", (*mutagen.Daemon).PauseSessions},
		{"resume", "Resume all file sync sessions for a codebox", "Resumed", (*mutagen.Daemon).ResumeSessions},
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

// syncDaemon returns the data directory's own mutagen daemon, which every
// file sync command talks to, with its output going to the command's.
func syncDaemon(cmd *cobra.Command, dataDir string, log *slog.Logger) (*mutagen.Daemon, error) {
	return mutagen.NewDaemon(dataDir, cmdStreams(cmd), log)
}

// stopSyncSessions terminates a box's file sync sessions, best effort: left
// running, they retry against a host that is stopped or gone.
func stopSyncSessions(cmd *cobra.Command, dataDir, name string, log *slog.Logger) {
	stopSyncSessionsWithin(cmd.Context(), cmd, dataDir, name, log)
}

// stopSyncSessionsWithin is stopSyncSessions, within ctx rather than the
// command's.
func stopSyncSessionsWithin(ctx context.Context, cmd *cobra.Command, dataDir, name string, log *slog.Logger) {
	if mutagen.EnsureInstalled() != nil {
		return
	}

	d, err := syncDaemon(cmd, dataDir, log)
	if err != nil {
		log.Warn("could not find the file sync sessions; they may keep retrying", "error", err)

		return
	}

	// Without file sync ever having been used here, there is no session,
	// and no daemon to start for nothing.
	if !d.Used() {
		return
	}

	if err := d.StopSessions(ctx, name); err != nil {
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

	// The mode is mutagen's to judge: an unknown one fails the first
	// 'mutagen sync create', before any session exists.
	mode := stringFlag(cmd, "mode")

	// Parse and check every path pair before creating any session, so a typo
	// in the last one does not leave the earlier ones running.
	pairs, err := parsePathPairs(pathArgs)
	if err != nil {
		return err
	}

	d, err := syncDaemon(cmd, dataDir, log)
	if err != nil {
		return err
	}

	// A daemon that could not start fails before the box is looked up.
	if err := d.Prepare(); err != nil {
		return err
	}

	hostAlias, err := prepareSyncHost(cmd, dataDir, name, log)
	if err != nil {
		return err
	}

	// Until its sessions are created, the daemon may have none, and another
	// command ending the last of its own must not stop it meanwhile.
	release, err := d.Hold(cmd.Context())
	if err != nil {
		return err
	}

	defer func() {
		if err := release(); err != nil {
			log.Warn("releasing the lock on file sync's mutagen daemon", "error", err)
		}
	}()

	out := cmd.OutOrStdout()

	for i, pair := range pairs {
		opts := mutagen.CreateOpts{
			Box:        name,
			LocalPath:  pair.local,
			RemotePath: pair.remote,
			HostAlias:  hostAlias,
			SyncMode:   mode,
		}

		if _, err := fmt.Fprintf(out, "Starting sync: %s -> %s\n", pair.local, pair.remote); err != nil {
			return err
		}

		if err := d.CreateSession(cmd.Context(), opts); err != nil {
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

// prepareSyncHost points the box's SSH aliases in codebox's ssh_config,
// which the ssh file sync runs reads alone, at where the box can be reached
// now, and returns the alias to connect through.
//
// The address is resolved afresh, as 'codebox ssh' does: a tailnet box may
// have been renamed on the tailnet since its address was recorded. The box's
// host key is pinned first if it is not, since mutagen's ssh checks it
// strictly and pins none itself. The alias is the one carrying the box's
// key, which no other box shares: a session that outlives its box reaches no
// box, rather than one created since under the same name.
func prepareSyncHost(cmd *cobra.Command, dataDir, name string, log *slog.Logger) (string, error) {
	st, err := loadRunningBox(dataDir, name)
	if err != nil {
		return "", err
	}

	// Not waited for: how the box was set up does not matter.
	host, err := connectAddress(cmd, dataDir, st, 0, false, false, log)
	if err != nil {
		return "", err
	}

	keyID, err := pointBoxEntry(cmd.Context(), dataDir, st, host, log)
	if err != nil {
		return "", err
	}

	return sshconfig.InternalAlias(name, keyID), nil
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

	d, err := syncDaemon(cmd, dataDir, log)
	if err != nil {
		return err
	}

	if err := act(d, cmd.Context(), name); err != nil {
		return err
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s sync sessions for %s\n", verb, name)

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

// runFileSyncLs lists the sessions of the box named, or with no name, of
// every box: the data directory's daemon has no others.
func runFileSyncLs(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	if err := mutagen.EnsureInstalled(); err != nil {
		return err
	}

	var box string

	if len(args) > 0 {
		box = args[0]

		if _, err := loadBoxByName(dataDir, box); err != nil {
			return err
		}
	} else {
		all, err := state.ListAll(dataDir, log)
		if err != nil {
			return fmt.Errorf("listing boxes: %w", err)
		}

		if len(all) == 0 {
			_, err := fmt.Fprintln(cmd.ErrOrStderr(), "No codeboxes found, so no file sync sessions.")

			return err
		}
	}

	d, err := syncDaemon(cmd, dataDir, log)
	if err != nil {
		return err
	}

	return d.ListSessions(cmd.Context(), box)
}
