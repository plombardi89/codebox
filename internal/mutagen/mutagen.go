// Package mutagen wraps the mutagen CLI to manage file-sync sessions between
// a local machine and a remote codebox.
//
// Every data directory has a mutagen daemon of its own, which only codebox
// talks to: its data, and the ssh and scp it runs, are in the data
// directory's mutagen directory (see Dir). Sessions are not in the user's
// own mutagen daemon, nor in another data directory's.
package mutagen

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/lock"
	"github.com/plombardi89/codebox/internal/terminal"
)

// Streams are the destinations for a mutagen child process's output.
//
// They are supplied by the caller rather than taken from the process so that
// mutagen's output interleaves predictably with codebox's own and can be
// captured in tests.
type Streams struct {
	Out    io.Writer
	ErrOut io.Writer
}

// LabelManaged is applied to every session so we can enumerate codebox sessions.
const LabelManaged = "codebox=true"

// LabelBoxKey is the label key used to tag sessions with their box name.
const LabelBoxKey = "codebox-box"

// DefaultSyncMode is the mode 'filesync start' creates sessions with unless
// --mode chooses another.
const DefaultSyncMode = "two-way-safe"

// EnsureInstalled checks that a mutagen binary is available in PATH.
//
// It does not check the version: the oldest usable release is 0.12, and an
// older one fails at once on the first --label-selector with its own error.
func EnsureInstalled() error {
	if _, err := exec.LookPath("mutagen"); err != nil {
		return fmt.Errorf(
			"mutagen is not installed or not in PATH; install it from https://mutagen.io: %w", err,
		)
	}

	return nil
}

// Dir returns the mutagen directory of the data directory dataDir: the data
// directory of its mutagen daemon, which holds the daemon's socket and
// sessions, and in bin, the ssh and scp the daemon runs.
func Dir(dataDir string) string {
	return filepath.Join(dataDir, "mutagen")
}

// Daemon runs mutagen commands against a data directory's own mutagen
// daemon, which the first of them starts, sending their output to streams.
type Daemon struct {
	dataDir string
	streams Streams
	log     *slog.Logger

	prepared bool
}

// NewDaemon returns the mutagen daemon of the data directory dataDir.
func NewDaemon(dataDir string, streams Streams, log *slog.Logger) (*Daemon, error) {
	// mutagen requires MUTAGEN_DATA_DIRECTORY to be absolute.
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolving %s: %w", dataDir, err)
	}

	return &Daemon{dataDir: abs, streams: streams, log: log}, nil
}

// dir is the daemon's data directory.
func (d *Daemon) dir() string {
	return Dir(d.dataDir)
}

// MayHaveSessions lets down and rm avoid starting a daemon just to stop it.
// Mutagen keeps sessions across daemon restarts, one file per session. Its
// wrappers and other data remain even after the last session is gone. If we
// can't tell, let Mutagen handle cleanup as usual.
func (d *Daemon) MayHaveSessions() bool {
	entries, err := os.ReadDir(filepath.Join(d.dir(), "sessions"))
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}

	return len(entries) != 0
}

// Prepare readies the daemon's directory for the daemon to start in: the
// path of its socket must fit in one, and the ssh and scp it will run are
// written, or written again if they are not what they should be. Every sync
// command, which starts the daemon if it is not running, is run after it.
func (d *Daemon) Prepare() error {
	if d.prepared {
		return nil
	}

	if err := checkSocketPath(d.dir()); err != nil {
		return err
	}

	if err := writeWrappers(d.binDir(), d.dataDir); err != nil {
		return err
	}

	d.prepared = true

	return nil
}

// SessionName returns a deterministic session name for a box + path pair.
// Format: codebox-<name>-<hash8> where hash8 is derived from the paths.
func SessionName(box, localPath, remotePath string) string {
	h := sha256.Sum256([]byte(localPath + "\x00" + remotePath))

	return fmt.Sprintf("%s%s-%x", boxname.HostPrefix, box, h[:4])
}

// Selector returns the label selector that matches the sessions of the box
// named box, or with box "", of every box.
func Selector(box string) string {
	if box == "" {
		return LabelManaged
	}

	return LabelBoxKey + "=" + box
}

// ParsePathPair splits a "<local>:<remote>" argument into its two components.
//
// The split is on the last colon so that a drive-qualified local path is not
// mangled. Note that codebox itself is Unix-only (see the build constraints on
// the SSH and locking code), so such a path would arrive only via a shared
// data directory, not from a Windows host running codebox.
func ParsePathPair(arg string) (local, remote string, err error) {
	idx := strings.LastIndex(arg, ":")
	if idx < 0 {
		return "", "", fmt.Errorf("invalid path pair %q: expected <local>:<remote>", arg)
	}

	local = arg[:idx]
	remote = arg[idx+1:]

	if local == "" {
		return "", "", fmt.Errorf("invalid path pair %q: local path is empty", arg)
	}

	if remote == "" {
		return "", "", fmt.Errorf("invalid path pair %q: remote path is empty", arg)
	}

	return local, remote, nil
}

// CreateOpts holds the parameters for creating a sync session.
type CreateOpts struct {
	Box        string // the box's name
	LocalPath  string
	RemotePath string
	HostAlias  string // SSH config host alias (e.g. "codebox-mybox.<node>")
	SyncMode   string // e.g. "two-way-safe"
}

// CreateSession creates a new mutagen sync session.
func (d *Daemon) CreateSession(ctx context.Context, opts CreateOpts) error {
	return d.run(ctx, d.streams, createArgs(opts)...)
}

// createArgs builds the argument list for "mutagen sync create".
//
// It is separated from CreateSession so the argument construction, which
// encodes the labels codebox relies on to find its own sessions later, can be
// asserted without a mutagen binary.
//
// The remote endpoint is the box's SSH host alias, which codebox's ssh_config
// maps to the box's address, port, user and identity file.
func createArgs(opts CreateOpts) []string {
	return []string{
		"sync", "create",
		"--name", SessionName(opts.Box, opts.LocalPath, opts.RemotePath),
		"--sync-mode", opts.SyncMode,
		"--label", LabelManaged,
		"--label", LabelBoxKey + "=" + opts.Box,
		opts.LocalPath,
		opts.HostAlias + ":" + opts.RemotePath,
	}
}

// StopSessions terminates all mutagen sync sessions for a box. A daemon left
// with no session then is stopped too, best effort: it would otherwise run,
// for nothing, until the machine stops.
func (d *Daemon) StopSessions(ctx context.Context, box string) error {
	if err := d.runForBox(ctx, "terminate", box); err != nil {
		return err
	}

	if err := d.stopIfIdle(ctx); err != nil {
		d.log.Warn("could not stop file sync's mutagen daemon, which may have no session left", "error", err)
	}

	return nil
}

// Hold keeps the daemon from being stopped for want of sessions, by this
// codebox process or another, until release is called. 'filesync start'
// holds it while it creates sessions, which the daemon has none of until
// then. It waits while another process holds it, until ctx is done.
func (d *Daemon) Hold(ctx context.Context) (release func() error, err error) {
	return lock.MutagenWait(ctx, d.dataDir)
}

// stopIfIdle stops the daemon if it has no session at all, unless another
// codebox process holds it: one creating sessions has none until it has
// created them.
func (d *Daemon) stopIfIdle(ctx context.Context) (err error) {
	unlock, err := lock.Mutagen(d.dataDir)
	if errors.Is(err, lock.ErrLocked) {
		d.log.Debug("another codebox process is using file sync's mutagen daemon; leaving it running")

		return nil
	} else if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, unlock()) }()

	var out bytes.Buffer

	if err := d.run(ctx, Streams{Out: &out, ErrOut: d.streams.ErrOut}, "sync", "list"); err != nil {
		return err
	}

	if !noSessions(out.String()) {
		return nil
	}

	d.log.Debug("stopping file sync's mutagen daemon, which has no session left", "data_directory", d.dir())

	return d.run(ctx, d.streams, "daemon", "stop")
}

// noSessions reports whether out, what 'mutagen sync list' printed, says the
// daemon has no session: "No synchronization sessions found", between lines
// of dashes, as every release since 0.12 prints it, and nothing else.
func noSessions(out string) bool {
	var said []string

	for line := range strings.Lines(out) {
		if line = strings.TrimSpace(line); strings.Trim(line, "-") != "" {
			said = append(said, line)
		}
	}

	return slices.Equal(said, []string{"No synchronization sessions found"})
}

// PauseSessions pauses all mutagen sync sessions for a box.
func (d *Daemon) PauseSessions(ctx context.Context, box string) error {
	return d.runForBox(ctx, "pause", box)
}

// ResumeSessions resumes all mutagen sync sessions for a box.
func (d *Daemon) ResumeSessions(ctx context.Context, box string) error {
	return d.runForBox(ctx, "resume", box)
}

// ListSessions lists the mutagen sync sessions of a box, or with box "", of
// every box.
func (d *Daemon) ListSessions(ctx context.Context, box string) error {
	return d.runForBox(ctx, "list", box)
}

// runForBox runs a "mutagen sync" subcommand on every session of a box.
func (d *Daemon) runForBox(ctx context.Context, subcommand, box string) error {
	return d.run(ctx, d.streams, "sync", subcommand, "--label-selector", Selector(box))
}

// run executes a mutagen command against the daemon, sending its output to
// streams. args always start with a command and a subcommand, which name the
// command in an error.
//
// MUTAGEN_DATA_DIRECTORY selects the daemon, and has a sync command start it
// there if it is not running. MUTAGEN_SSH_PATH is read by the daemon when it
// starts: it runs the ssh and scp there, which Prepare writes first.
func (d *Daemon) run(ctx context.Context, streams Streams, args ...string) error {
	if args[0] == "sync" {
		if err := d.Prepare(); err != nil {
			return err
		}
	}

	d.log.Debug("running mutagen", "args", args, "data_directory", d.dir())

	// G204: mutagen is resolved from PATH and args are built internally from
	// validated box names and user-supplied sync paths, never a shell string.
	cmd := exec.CommandContext(ctx, "mutagen", args...) //nolint:gosec // See note above.

	cmd.Env = append(os.Environ(), "MUTAGEN_DATA_DIRECTORY="+d.dir(), "MUTAGEN_SSH_PATH="+d.binDir())
	cmd.Stdout = streams.Out

	// Mutagen redraws daemon startup messages on stderr even when piped.
	// Keep those in verbose diagnostics without swallowing warnings or errors
	// that arrive in the same write.
	var diagnostics strings.Builder

	cmd.Stderr = &diagnostics
	err := cmd.Run()

	for line := range strings.Lines(strings.ReplaceAll(diagnostics.String(), "\r", "\n")) {
		message := strings.TrimSpace(line)
		switch {
		case message == "":
		case message == "Attempting to start Mutagen daemon...", strings.HasPrefix(message, "Started Mutagen daemon in background"):
			d.log.Debug(message)
		case streams.ErrOut != nil:
			if _, writeErr := fmt.Fprintln(streams.ErrOut, terminal.Line(message)); writeErr != nil {
				err = errors.Join(err, writeErr)
			}
		}
	}

	if err != nil {
		return fmt.Errorf("mutagen %s: %w", strings.Join(args[:2], " "), err)
	}

	return nil
}
