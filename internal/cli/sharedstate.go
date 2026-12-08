package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/statesync"
)

// syncKind is how a command takes part in sharing the data directory's state
// with other machines, through a git repository (see statesync). A data
// directory whose state is not shared syncs nothing, whatever the command.
type syncKind int

const (
	// syncNone commands neither bring the state up to date nor send it.
	syncNone syncKind = iota

	// syncRead commands read boxes, and may record what they learn of
	// them: a pinned host key, a refreshed status. If the state cannot be
	// brought up to date, they go on with this machine's copy.
	syncRead

	// syncChange commands change boxes, and their cloud resources. Acting
	// on a copy of a box that is behind another machine's could orphan
	// what that machine created, so they refuse to go on with one that
	// could not be brought up to date -- unless with --offline, and only
	// if the repository could not be reached.
	syncChange
)

// syncPolicy is how a command syncs.
type syncPolicy struct {
	kind syncKind

	// box is set for a command whose first argument is the box it acts on,
	// which a conflict blocks.
	box bool

	// connect is set for a command that connects to its box: on a blocked
	// box, only with a host key pinned already, whichever version of the
	// box is right.
	connect bool
}

// syncPolicies are the commands' policies, by their path under the root
// command. A command with none is taken to change boxes.
//
//nolint:gochecknoglobals // Effectively a constant table.
var syncPolicies = map[string]syncPolicy{
	"up":              {kind: syncChange, box: true},
	"down":            {kind: syncChange, box: true},
	"rm":              {kind: syncChange, box: true},
	"auth":            {kind: syncNone},
	"auth github":     {kind: syncChange, box: true},
	"firewall":        {kind: syncNone},
	"firewall allow":  {kind: syncChange, box: true},
	"firewall revoke": {kind: syncChange, box: true},
	"firewall ls":     {kind: syncRead, box: true},
	"ls":              {kind: syncRead},
	"ssh":             {kind: syncRead, box: true, connect: true},
	"opencode":        {kind: syncRead, box: true, connect: true},
	"filesync start":  {kind: syncRead, box: true, connect: true},
	"filesync stop":   {kind: syncRead, box: true},
	"filesync pause":  {kind: syncRead, box: true},
	"filesync resume": {kind: syncRead, box: true},
	"filesync ls":     {kind: syncRead},

	// They sync themselves, as each needs to.
	"state":         {kind: syncNone},
	"state init":    {kind: syncNone},
	"state status":  {kind: syncNone},
	"state resolve": {kind: syncNone},
}

// policyOf returns the policy of the command cmd, under root.
func policyOf(root, cmd *cobra.Command) syncPolicy {
	path := strings.TrimPrefix(cmd.CommandPath(), root.Name()+" ")

	if policy, ok := syncPolicies[path]; ok {
		return policy
	}

	return syncPolicy{kind: syncChange}
}

// stateSyncer is a data directory's shared state, as commands sync it.
type stateSyncer interface {
	Pull(ctx context.Context) error
	Push(ctx context.Context, message string) error
	Commit(ctx context.Context, message string) error
}

// openStateSync returns the shared state of dataDir, or nil if it is not
// shared. A variable for tests.
var openStateSync = func(ctx context.Context, dataDir string, opts statesync.Options) (stateSyncer, error) {
	r, err := statesync.Open(ctx, dataDir, opts)
	if err != nil || r == nil {
		return nil, err
	}

	return r, nil
}

// syncOptions are the options the commands sync the shared state of dataDir
// with: a box another machine deleted, or created afresh, has its file sync
// and ssh_config entry here removed, as statesync removes its files.
func syncOptions(cmd *cobra.Command, dataDir string, log *slog.Logger) statesync.Options {
	return statesync.Options{
		Log: log,
		BoxGone: func(ctx context.Context, name string) {
			stopSyncSessionsWithin(ctx, cmd, dataDir, name, log)

			//nolint:contextcheck // The edit waits for its lock with a deadline of its own.
			if err := sshconfig.RemoveBoxEntry(dataDir, name); err != nil {
				log.Warn("could not remove the SSH config entry of a box another machine deleted or replaced",
					"name", name, "error", err)
			}
		},
	}
}

// withSharedState makes every command under root sync the data directory's
// state, if it is shared, as its policy says: brought up to date before the
// command runs, and what the command changed sent after, however it ends.
func withSharedState(root *cobra.Command, dataDir *string, offline *bool, log *slog.Logger) {
	var wrap func(*cobra.Command)

	wrap = func(cmd *cobra.Command) {
		for _, sub := range cmd.Commands() {
			wrap(sub)
		}

		policy := policyOf(root, cmd)
		if cmd == root || cmd.RunE == nil || policy.kind == syncNone {
			return
		}

		run := cmd.RunE
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			return runShared(cmd, args, run, policy, *dataDir, *offline, log)
		}
	}

	wrap(root)
}

// commandSync is a command's shared state, which it runs with.
type commandSync struct {
	syncer  stateSyncer
	message string
	log     *slog.Logger

	// reached is cleared when the state could not be brought up to date:
	// what the command changes is then committed here, and not sent, which
	// would fail too.
	reached bool
}

type commandSyncKey struct{}

// sharedStateOf returns the shared state the command running with ctx syncs,
// or nil.
func sharedStateOf(ctx context.Context) *commandSync {
	if cs, ok := ctx.Value(commandSyncKey{}).(*commandSync); ok {
		return cs
	}

	return nil
}

// finishTimeout bounds sending what a command changed, once it is done.
const finishTimeout = 30 * time.Second

// runShared runs the command run with the data directory's shared state, if
// it is shared, as policy says.
func runShared(
	cmd *cobra.Command, args []string, run func(*cobra.Command, []string) error,
	policy syncPolicy, dataDir string, offline bool, log *slog.Logger,
) error {
	ctx := cmd.Context()

	syncer, err := openStateSync(ctx, dataDir, syncOptions(cmd, dataDir, log))
	if err != nil {
		return err
	}

	if syncer == nil {
		return run(cmd, args)
	}

	cs := &commandSync{
		syncer: syncer, message: strings.Join(append([]string{cmd.CommandPath()}, args...), " "),
		log: log, reached: true,
	}

	if err := cs.syncer.Pull(ctx); err != nil {
		cs.reached = false

		if err := pullFailed(policy, offline, err, log); err != nil {
			return err
		}
	}

	if policy.box && len(args) > 0 {
		if err := checkBlocked(dataDir, args[0], policy, log); err != nil {
			return err
		}
	}

	cmd.SetContext(context.WithValue(ctx, commandSyncKey{}, cs))

	defer cs.send(ctx)

	return run(cmd, args)
}

// pullFailed decides whether a command goes on, by policy, when the shared
// state could not be brought up to date, with err.
func pullFailed(policy syncPolicy, offline bool, err error, log *slog.Logger) error {
	unreachable := errors.Is(err, statesync.ErrUnreachable)
	busy := errors.Is(err, statesync.ErrBusy)

	switch {
	// Until it is finished, a box's files may be some from before it and
	// some from after: nothing is to act on them, nor read them.
	case errors.Is(err, statesync.ErrInterrupted):
		return fmt.Errorf("%w; run the command again once no other codebox command is running here, which "+
			"finishes it", err)

	case policy.kind == syncRead:
		log.Warn("could not bring the shared state up to date; using this machine's copy, which may be behind",
			"error", err)

		return nil

	case offline && (unreachable || busy):
		log.Warn("--offline: going on with this machine's copy of the state, which may be behind; what this "+
			"command changes is sent by a later one", "error", err)

		return nil

	case unreachable:
		return fmt.Errorf("%w; this machine's copy of the state may be behind another machine's, and acting on a "+
			"box from it could leave what that machine made unrecorded. Run the command again once the "+
			"repository can be reached, or pass --offline to go on with this machine's copy", err)

	case busy:
		return fmt.Errorf("%w, so the state cannot be brought up to date. Run the command again once it is done, "+
			"or pass --offline to go on with this machine's copy, which may be behind", err)

	default:
		return fmt.Errorf("the shared state cannot be brought up to date: %w; 'codebox state status' shows "+
			"how it stands", err)
	}
}

// errBlocked reports a box changed differently on two machines, which no
// command changes until one version of it is chosen.
var errBlocked = errors.New("blocked by a conflict")

// checkBlocked refuses, by policy, a command on the box name, if a conflict
// blocks it. One that reads it goes on with the version this machine has,
// and one that connects to it only if a host key is pinned to check it by.
func checkBlocked(dataDir, name string, policy syncPolicy, log *slog.Logger) error {
	blocked, err := statesync.Blocked(dataDir, name)
	if err != nil || !blocked {
		return err
	}

	if policy.kind == syncChange {
		return blockedError(name, "is changed no further until one version is chosen")
	}

	if policy.connect {
		pinned, err := hostkey.Pinned(datadir.SSHDir(dataDir, name), name)
		if err != nil {
			return err
		}

		if !pinned {
			return blockedError(name, "no host key is pinned for it here to check it by")
		}
	}

	log.Warn("the box was changed differently on two machines; using the version this machine has until one is "+
		"chosen with 'codebox state resolve'", "name", name)

	return nil
}

// blockedError reports that the box name is blocked by a conflict, and
// what that means, and how to unblock it.
func blockedError(name, what string) error {
	return fmt.Errorf("%s is %w: it was changed differently on two machines, and %s; 'codebox state status' "+
		"shows its versions, and 'codebox state resolve %s <version>' chooses one", name, errBlocked, what, name)
}

// lockBoxToChange is lockBox, for a command that changes the box: one a
// conflict blocks is refused. That is checked under the lock, too late for
// another command to block the box before it is acted on: bringing the
// state up to date takes the box's lock to change it.
func lockBoxToChange(dataDir, name string, log *slog.Logger) (release func(), err error) {
	release, err = lockBox(dataDir, name, log)
	if err != nil {
		return nil, err
	}

	blocked, err := statesync.Blocked(dataDir, name)
	if err == nil && blocked {
		err = blockedError(name, "is changed no further until one version is chosen")
	}

	if err != nil {
		release()

		return nil, err
	}

	return release, nil
}

// send sends what the command changed, or commits it here if the state
// could not be brought up to date. It is bounded, and done even once ctx is
// canceled: an interrupted command's changes are worth sending as much as
// any.
func (cs *commandSync) send(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()

	var err error

	if cs.reached {
		err = cs.syncer.Push(ctx, cs.message)
	} else {
		err = cs.syncer.Commit(ctx, cs.message)
	}

	if err != nil {
		cs.log.Warn("could not send what this command changed to the shared state; it is kept here, for the next "+
			"command to send", "error", err)
	}
}

// flushState sends what the command running with ctx has changed so far, now
// rather than when it is done: before it gives way to ssh, which never
// returns, or before it waits long. It reports whether the state is shared,
// and so whether what it changed may have been merged with another
// machine's, and be another than it was.
func flushState(ctx context.Context) bool {
	cs := sharedStateOf(ctx)
	if cs == nil {
		return false
	}

	cs.send(ctx)

	return true
}

// pullState brings the shared state of the command running with ctx up to
// date, now: before it decides on what another machine may have changed
// since it started. A failure is reported, and this machine's copy used.
func pullState(ctx context.Context) {
	cs := sharedStateOf(ctx)
	if cs == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()

	err := cs.syncer.Pull(ctx)
	cs.reached = err == nil

	if err != nil {
		cs.log.Warn("could not bring the shared state up to date; using this machine's copy, which may be behind",
			"error", err)
	}
}

// checkFlushed checks that the box st is the same VM once the shared state
// has been flushed, which may have merged another machine's changes into it.
func checkFlushed(dataDir string, st *state.Box) error {
	now, err := loadRunningBox(dataDir, st.Name)
	if err != nil || !sameVM(now, st) {
		return fmt.Errorf("%s was deleted, stopped or rebuilt meanwhile, on this machine or another; run the "+
			"command again", st.Name)
	}

	return nil
}
