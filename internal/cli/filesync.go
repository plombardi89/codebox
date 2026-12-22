package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/terminal"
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
		use, short, step, verb string
		act                    sessionAction
	}{
		{"stop", "Stop all file sync sessions for a box", "Stopping", "Stopped", (*mutagen.Daemon).StopSessions},
		{"pause", "Pause all file sync sessions for a box", "Pausing", "Paused", (*mutagen.Daemon).PauseSessions},
		{"resume", "Resume all file sync sessions for a box", "Resuming", "Resumed", (*mutagen.Daemon).ResumeSessions},
	} {
		action := &cobra.Command{
			Use:               c.use + " <name>",
			Short:             c.short,
			Args:              withBoxName(cobra.ExactArgs(1)),
			ValidArgsFunction: completeBoxNames(log),
			RunE: func(cmd *cobra.Command, args []string) error {
				return runFileSyncAction(cmd, args[0], *dataDir, c.step, c.verb, c.act, log)
			},
		}
		if c.use == "resume" {
			addTailnetFlag(action)
		}

		cmd.AddCommand(action)
	}

	return cmd
}

func requireMutagen() error {
	if err := mutagen.EnsureInstalled(); err != nil {
		return explain(err, "Cannot find mutagen on this machine.",
			"Install Mutagen and add mutagen to PATH: https://mutagen.io")
	}

	return nil
}

// Mutagen reports its own progress on stdout. Only the list command needs
// that stream as its result; other commands print their own confirmation.
func syncDaemon(cmd *cobra.Command, dataDir string, log *slog.Logger) (*mutagen.Daemon, error) {
	streams := mutagen.Streams{Out: io.Discard, ErrOut: cmd.ErrOrStderr()}
	if log.Enabled(cmd.Context(), slog.LevelDebug) {
		streams.Out = slog.NewLogLogger(log.Handler(), slog.LevelDebug).Writer()
	}

	return mutagen.NewDaemon(dataDir, streams, log)
}

// stopSyncSessions terminates a box's file sync sessions, best effort: left
// running, they retry against a host that is stopped or gone.
func stopSyncSessions(cmd *cobra.Command, dataDir, name string, log *slog.Logger) {
	d, err := syncDaemon(cmd, dataDir, log)
	if err != nil {
		log.Warn("could not find the file sync sessions; they may keep retrying", "error", err)

		return
	}

	if !d.MayHaveSessions() || mutagen.EnsureInstalled() != nil {
		return
	}

	finish := startStep(cmd.Context(), cmd.ErrOrStderr(), log, "Stopping file sync")
	err = d.StopSessions(cmd.Context(), name)
	finish(err)

	if err != nil {
		log.Warn("could not terminate file sync sessions; they may keep retrying", "error", err)
	}
}

func newFileSyncStartCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:               "start <name> <local>:<remote> [<local>:<remote> ...]",
		Short:             "Start file sync sessions between local and remote paths",
		Args:              withBoxName(cobra.MinimumNArgs(2)),
		ValidArgsFunction: completeBoxNames(log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileSyncStart(cmd, args, *dataDir, log)
		},
	}

	addTailnetFlag(cmd)
	cmd.Flags().String("mode", mutagen.DefaultSyncMode,
		"mutagen sync mode: two-way-safe, two-way-resolved, one-way-safe or one-way-replica")

	return cmd
}

func runFileSyncStart(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	name := args[0]
	pathArgs := args[1:]

	if err := requireMutagen(); err != nil {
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

	progress := terminal.New(cmd.ErrOrStderr())

	for i, pair := range pairs {
		opts := mutagen.CreateOpts{
			Box:        name,
			LocalPath:  pair.local,
			RemotePath: pair.remote,
			HostAlias:  hostAlias,
			SyncMode:   mode,
		}

		if !log.Enabled(cmd.Context(), slog.LevelDebug) {
			writeProgress(progress, "  %s -> %s\n", terminal.Line(pair.local), terminal.Line(pair.remote))
		}

		label := fmt.Sprintf("Starting sync %d of %d", i+1, len(pairs))
		finish := startStep(cmd.Context(), progress, log, label)
		err = d.CreateSession(cmd.Context(), opts)
		finish(err)

		if err != nil {
			// Report what is already running so the user knows the state
			// they have been left in.
			if i > 0 {
				log.Warn("earlier sync sessions are running. Stop them with 'codebox filesync stop "+name+"'",
					"box", name, "created", i)
			}

			return fmt.Errorf("creating sync session for %s: %w", pathArgs[i], err)
		}
	}

	return syncResult(cmd, "Started", name, len(pairs))
}

// prepareSyncHost finds the box's machine on the tailnet, records it in
// codebox's ssh_config and known_hosts, which the ssh file sync runs reads
// alone, and returns the alias to connect through: the machine's node
// alias, which no other machine has. A session that outlives the machine
// reaches no box, rather than the machine that replaced it, whose keys are
// recorded under another alias.
func prepareSyncHost(cmd *cobra.Command, dataDir, name string, log *slog.Logger) (string, error) {
	// Not waited for: how the box was set up does not matter.
	peer, err := connectBox(cmd, dataDir, name, 0, log)
	if err != nil {
		return "", err
	}

	return sshconfig.NodeAlias(name, peer.ID), nil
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
			return nil, explain(nil, fmt.Sprintf("Remote path %q must be absolute.", remote),
				"Use a path starting with '/', for example ./src:/home/dev/src.")
		}

		pairs = append(pairs, pathPair{local: local, remote: remote})
	}

	return pairs, nil
}

// runFileSyncAction applies act to every sync session of a box and reports
// it with verb.
func runFileSyncAction(
	cmd *cobra.Command, name, dataDir, step, verb string, act sessionAction, log *slog.Logger,
) error {
	if err := requireMutagen(); err != nil {
		return err
	}

	// Resume reconnects an existing, node-pinned session. Do not refresh
	// the SSH entry here: a rebuilt box needs a new sync session.
	if cmd.Name() == "resume" {
		n, err := connectionNetwork(cmd, dataDir, name)
		if err != nil {
			return err
		}

		if n.Domain != "" {
			st, err := readTailnet(cmd.Context())
			if err != nil {
				return explainUnreachable(name, err)
			}

			if err := n.check(st); err != nil {
				return err
			}
		}
	}

	// The data directory's own daemon is asked, and no provider: a box's
	// sessions are this machine's, whatever has become of the box.
	d, err := syncDaemon(cmd, dataDir, log)
	if err != nil {
		return err
	}

	finish := startStep(cmd.Context(), cmd.ErrOrStderr(), log, step+" file sync")
	err = act(d, cmd.Context(), name)
	finish(err)

	if err != nil {
		return err
	}

	return syncResult(cmd, verb, name, 0)
}

func syncResult(cmd *cobra.Command, verb, name string, count int) error {
	sessions := "sync sessions"
	if count == 1 {
		sessions = "1 sync session"
	} else if count > 1 {
		sessions = fmt.Sprintf("%d sync sessions", count)
	}

	out := terminal.New(cmd.OutOrStdout())
	_, err := fmt.Fprintf(out, "%s %s for %s.\n", out.Success(verb), sessions, out.Bold(name))

	return err
}

func newFileSyncLsCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:               "ls [<name>]",
		Aliases:           []string{"status"},
		Short:             "List file sync sessions and their status",
		Args:              withBoxName(cobra.MaximumNArgs(1)),
		ValidArgsFunction: completeBoxNames(log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileSyncLs(cmd, args, *dataDir, log)
		},
	}
}

// runFileSyncLs lists the sessions of the box named, or with no name, of
// every box: the data directory's daemon has no others.
func runFileSyncLs(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	if err := requireMutagen(); err != nil {
		return err
	}

	var box string
	if len(args) > 0 {
		box = args[0]
	}

	streams := mutagen.Streams{Out: cmd.OutOrStdout(), ErrOut: cmd.ErrOrStderr()}

	d, err := mutagen.NewDaemon(dataDir, streams, log)
	if err != nil {
		return err
	}

	return d.ListSessions(cmd.Context(), box)
}
