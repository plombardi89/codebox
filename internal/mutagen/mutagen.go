// Package mutagen wraps the mutagen CLI to manage file-sync sessions between
// a local machine and a remote codebox.
package mutagen

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"strings"

	"github.com/plombardi89/codebox/internal/boxname"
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

// LabelKeyKey is the label key used to tag sessions with the ID of their box's
// key pair.
const LabelKeyKey = "codebox-key"

// Box identifies the box a session syncs with.
//
// A name alone does not: box names are unique only within a data directory,
// and the mutagen daemon is shared by every data directory on the machine.
// The ID of the box's key pair tells two boxes of the same name apart.
type Box struct {
	Name  string
	KeyID string
}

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

// SessionName returns a deterministic session name for a box + path pair.
// Format: codebox-<name>-<hash8> where hash8 is derived from the box's key and
// the paths.
func SessionName(box Box, localPath, remotePath string) string {
	h := sha256.Sum256([]byte(box.KeyID + "\x00" + localPath + "\x00" + remotePath))

	return fmt.Sprintf("%s%s-%x", boxname.HostPrefix, box.Name, h[:4])
}

// Selector returns the label selector that matches the sessions of the given
// boxes: by name and key for one box, by key for several.
func Selector(boxes ...Box) string {
	if len(boxes) == 1 {
		return fmt.Sprintf("%s=%s,%s=%s", LabelBoxKey, boxes[0].Name, LabelKeyKey, boxes[0].KeyID)
	}

	keys := make([]string, 0, len(boxes))
	for _, b := range boxes {
		keys = append(keys, b.KeyID)
	}

	return fmt.Sprintf("%s,%s in (%s)", LabelManaged, LabelKeyKey, strings.Join(keys, ","))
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
	Box        Box
	LocalPath  string
	RemotePath string
	HostAlias  string // SSH config host alias (e.g. "codebox-mybox-<keyid>")
	SyncMode   string // e.g. "two-way-safe"
}

// CreateSession creates a new mutagen sync session.
func CreateSession(ctx context.Context, streams Streams, opts CreateOpts, log *slog.Logger) error {
	return run(ctx, streams, createArgs(opts), log)
}

// createArgs builds the argument list for "mutagen sync create".
//
// It is separated from CreateSession so the argument construction, which
// encodes the labels codebox relies on to find its own sessions later, can be
// asserted without a mutagen binary.
//
// The remote endpoint is the box's SSH host alias, which the SSH config maps
// to the box's address, port, user and identity file.
func createArgs(opts CreateOpts) []string {
	return []string{
		"sync", "create",
		"--name", SessionName(opts.Box, opts.LocalPath, opts.RemotePath),
		"--sync-mode", opts.SyncMode,
		"--label", LabelManaged,
		"--label", LabelBoxKey + "=" + opts.Box.Name,
		"--label", LabelKeyKey + "=" + opts.Box.KeyID,
		opts.LocalPath,
		opts.HostAlias + ":" + opts.RemotePath,
	}
}

// StopSessions terminates all mutagen sync sessions for a box.
func StopSessions(ctx context.Context, streams Streams, box Box, log *slog.Logger) error {
	return runForBoxes(ctx, streams, "terminate", log, box)
}

// PauseSessions pauses all mutagen sync sessions for a box.
func PauseSessions(ctx context.Context, streams Streams, box Box, log *slog.Logger) error {
	return runForBoxes(ctx, streams, "pause", log, box)
}

// ResumeSessions resumes all mutagen sync sessions for a box.
func ResumeSessions(ctx context.Context, streams Streams, box Box, log *slog.Logger) error {
	return runForBoxes(ctx, streams, "resume", log, box)
}

// ListSessions lists the mutagen sync sessions of the given boxes, of which
// there must be at least one.
func ListSessions(ctx context.Context, streams Streams, log *slog.Logger, boxes ...Box) error {
	return runForBoxes(ctx, streams, "list", log, boxes...)
}

// runForBoxes runs a "mutagen sync" subcommand on every session of boxes.
func runForBoxes(ctx context.Context, streams Streams, subcommand string, log *slog.Logger, boxes ...Box) error {
	return run(ctx, streams, []string{"sync", subcommand, "--label-selector", Selector(boxes...)}, log)
}

// run executes a mutagen command, sending its output to the given streams.
// args always start with "sync" and a subcommand, which name the command in
// an error.
func run(ctx context.Context, streams Streams, args []string, log *slog.Logger) error {
	log.Debug("running mutagen", "args", args)

	// G204: mutagen is resolved from PATH and args are built internally from
	// validated box names and user-supplied sync paths, never a shell string.
	cmd := exec.CommandContext(ctx, "mutagen", args...) //nolint:gosec // See note above.
	cmd.Stdout = streams.Out
	cmd.Stderr = streams.ErrOut

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("mutagen %s: %w", strings.Join(args[:2], " "), err)
	}

	return nil
}
