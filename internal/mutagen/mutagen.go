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
	"slices"
	"strconv"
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

// DefaultSyncMode is the default mutagen sync mode.
const DefaultSyncMode = "two-way-safe"

// SyncModes lists the sync modes mutagen accepts.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var SyncModes = []string{
	"two-way-safe",
	"two-way-resolved",
	"one-way-safe",
	"one-way-replica",
}

// ValidateSyncMode reports whether mode is one mutagen understands.
//
// Without this an invalid --mode was passed straight through and only failed
// inside mutagen, after the SSH config files had already been modified.
func ValidateSyncMode(mode string) error {
	if slices.Contains(SyncModes, mode) {
		return nil
	}

	return fmt.Errorf("invalid sync mode %q: valid modes are %s", mode, strings.Join(SyncModes, ", "))
}

// MinVersion is the oldest mutagen release codebox supports. The commands here
// depend on --label-selector, which was introduced in v0.12.
const MinVersion = "0.12"

// EnsureInstalled checks that a usable mutagen binary is available in PATH.
func EnsureInstalled(ctx context.Context) error {
	path, err := exec.LookPath("mutagen")
	if err != nil {
		return fmt.Errorf(
			"mutagen is not installed or not in PATH; install it from https://mutagen.io: %w", err,
		)
	}

	// A too-old mutagen fails with an opaque "unknown flag" error deep inside
	// a sync command, so check up front.
	out, err := exec.CommandContext(ctx, path, "version").Output() //nolint:gosec // path comes from exec.LookPath.
	if err != nil {
		return fmt.Errorf("running 'mutagen version' (is the mutagen daemon available?): %w", err)
	}

	version := strings.TrimSpace(string(out))
	if !versionAtLeast(version, MinVersion) {
		return fmt.Errorf("mutagen %s is too old; codebox requires %s or newer", version, MinVersion)
	}

	return nil
}

// versionAtLeast reports whether a dotted version string is >= min.
// Unparseable input is accepted rather than blocking on a format change.
func versionAtLeast(version, minimum string) bool {
	parse := func(v string) []int {
		// Tolerate suffixes such as "0.18.1-beta".
		if i := strings.IndexAny(v, "-+ "); i >= 0 {
			v = v[:i]
		}

		var out []int

		for _, part := range strings.Split(v, ".") {
			n, err := strconv.Atoi(part)
			if err != nil {
				return nil
			}

			out = append(out, n)
		}

		return out
	}

	got, want := parse(version), parse(minimum)
	if got == nil || want == nil {
		return true
	}

	for i := range want {
		if i >= len(got) {
			return false
		}

		if got[i] != want[i] {
			return got[i] > want[i]
		}
	}

	return true
}

// SessionName returns a deterministic session name for a box + path pair.
// Format: codebox-<boxName>-<hash8> where hash8 is derived from the paths.
func SessionName(boxName, localPath, remotePath string) string {
	h := sha256.Sum256([]byte(localPath + "\x00" + remotePath))

	return fmt.Sprintf("%s%s-%x", boxname.HostPrefix, boxName, h[:4])
}

// BoxLabelSelector returns a mutagen label selector that matches all sessions
// for the given box name.
func BoxLabelSelector(boxName string) string {
	return fmt.Sprintf("%s=%s", LabelBoxKey, boxName)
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

// RemoteEndpoint formats a mutagen remote endpoint using an SSH host alias.
// The alias must be configured in the SSH config (see sshconfig package)
// so that ssh knows the hostname, port, user, and identity file.
func RemoteEndpoint(hostAlias, path string) string {
	return hostAlias + ":" + path
}

// CreateOpts holds the parameters for creating a sync session.
type CreateOpts struct {
	BoxName    string
	LocalPath  string
	RemotePath string
	HostAlias  string // SSH config host alias (e.g. "codebox-mybox")
	SyncMode   string // e.g. "two-way-safe"
}

// CreateSession creates a new mutagen sync session.
func CreateSession(ctx context.Context, streams Streams, opts CreateOpts, log *slog.Logger) error {
	args := createArgs(opts)

	log.Debug("creating mutagen session", "args", args)

	return run(ctx, streams.Out, streams.ErrOut, args, log)
}

// createArgs builds the argument list for "mutagen sync create".
//
// It is separated from CreateSession so the argument construction, which
// encodes the labels codebox relies on to find its own sessions later, can be
// asserted without a mutagen binary.
func createArgs(opts CreateOpts) []string {
	mode := opts.SyncMode
	if mode == "" {
		mode = DefaultSyncMode
	}

	return []string{
		"sync", "create",
		"--name", SessionName(opts.BoxName, opts.LocalPath, opts.RemotePath),
		"--sync-mode", mode,
		"--label", LabelManaged,
		"--label", fmt.Sprintf("%s=%s", LabelBoxKey, opts.BoxName),
		opts.LocalPath,
		RemoteEndpoint(opts.HostAlias, opts.RemotePath),
	}
}

// StopSessions terminates all mutagen sync sessions for a box.
func StopSessions(ctx context.Context, streams Streams, boxName string, log *slog.Logger) error {
	args := []string{
		"sync", "terminate",
		"--label-selector", BoxLabelSelector(boxName),
	}

	log.Debug("terminating mutagen sessions", "box", boxName)

	return run(ctx, streams.Out, streams.ErrOut, args, log)
}

// PauseSessions pauses all mutagen sync sessions for a box.
func PauseSessions(ctx context.Context, streams Streams, boxName string, log *slog.Logger) error {
	args := []string{
		"sync", "pause",
		"--label-selector", BoxLabelSelector(boxName),
	}

	log.Debug("pausing mutagen sessions", "box", boxName)

	return run(ctx, streams.Out, streams.ErrOut, args, log)
}

// ResumeSessions resumes all mutagen sync sessions for a box.
func ResumeSessions(ctx context.Context, streams Streams, boxName string, log *slog.Logger) error {
	args := []string{
		"sync", "resume",
		"--label-selector", BoxLabelSelector(boxName),
	}

	log.Debug("resuming mutagen sessions", "box", boxName)

	return run(ctx, streams.Out, streams.ErrOut, args, log)
}

// ListSessions lists mutagen sync sessions. If boxName is non-empty, only
// sessions for that box are shown. Returns the raw mutagen output.
func ListSessions(ctx context.Context, streams Streams, boxName string, log *slog.Logger) (string, error) {
	args := []string{"sync", "list"}
	if boxName != "" {
		args = append(args, "--label-selector", BoxLabelSelector(boxName))
	} else {
		args = append(args, "--label-selector", LabelManaged)
	}

	log.Debug("listing mutagen sessions", "box", boxName)

	return runOutput(ctx, streams.ErrOut, args, log)
}

// StatusSession shows the status of sync sessions for a box.
func StatusSession(ctx context.Context, streams Streams, boxName string, log *slog.Logger) (string, error) {
	args := []string{
		"sync", "list",
		"--label-selector", BoxLabelSelector(boxName),
	}

	log.Debug("getting mutagen session status", "box", boxName)

	return runOutput(ctx, streams.ErrOut, args, log)
}

// describe renders a mutagen subcommand for use in log and error messages.
// It tolerates short argument slices so that error formatting can never panic.
func describe(args []string) string {
	const maxParts = 2

	if len(args) > maxParts {
		args = args[:maxParts]
	}

	return strings.Join(args, " ")
}

// run executes a mutagen command, sending its output to the given streams.
func run(ctx context.Context, out, errOut io.Writer, args []string, log *slog.Logger) error {
	log.Debug("running mutagen", "args", args)

	// G204: mutagen is resolved from PATH and args are built internally from
	// validated box names and user-supplied sync paths, never a shell string.
	cmd := exec.CommandContext(ctx, "mutagen", args...) //nolint:gosec // See note above.
	cmd.Stdout = out
	cmd.Stderr = errOut

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("mutagen %s: %w", describe(args), err)
	}

	return nil
}

// runOutput executes a mutagen command and captures its stdout.
func runOutput(ctx context.Context, errOut io.Writer, args []string, log *slog.Logger) (string, error) {
	log.Debug("running mutagen", "args", args)

	// G204: see the note in run; args are built internally, not shell-parsed.
	cmd := exec.CommandContext(ctx, "mutagen", args...) //nolint:gosec // See note above.
	cmd.Stderr = errOut

	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("mutagen %s: %w", describe(args), err)
	}

	return string(out), nil
}
