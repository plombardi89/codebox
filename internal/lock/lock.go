// Package lock serializes codebox processes on this machine: on a box, on a
// data directory's ssh_config and mutagen daemon, and on the user's SSH config.
//
// The locks are advisory and cooperative: they only exclude other codebox
// processes. Each is released when its Unlock is called or when the process
// exits, so a crash cannot leave anything locked.
package lock

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// dataDirLocks holds the locks on a data directory's own files, in it. A box
// name cannot start with a dot, so no box can collide with it.
const dataDirLocks = ".locks"

// ErrLocked is returned when another codebox process holds a lock.
var ErrLocked = errors.New("another codebox process is operating on this box")

// Unlock releases a lock. It is safe to call more than once.
type Unlock func() error

// BoxDir returns the directory of the box locks, ~/.cache/codebox/locks.
//
// A box is its provider's, not a data directory's: every data directory on
// this machine sees the same boxes, so their locks are the user's, in one
// place, whatever the environment of the process that takes them.
func BoxDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding where box locks are kept: %w", err)
	}

	return filepath.Join(home, ".cache", "codebox", "locks"), nil
}

// Box acquires an exclusive lock on the box called name, failing at once
// with ErrLocked if another codebox process holds it.
//
// Without it, two 'codebox up mybox' on this machine could each find no box,
// and each create one.
func Box(name string) (Unlock, error) {
	dir, err := BoxDir()
	if err != nil {
		return nil, err
	}

	return tryLock(dir, name+".lock", name)
}

// tryLock takes an exclusive, non-blocking flock on <dir>/<file>. label
// names what is locked in ErrLocked.
func tryLock(dir, file, label string) (Unlock, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating lock directory: %w", err)
	}

	return tryFile(filepath.Join(dir, file), label)
}

// FileWait locks a file in an existing directory, waiting until ctx is done
// if another process holds it. The caller chooses the lock file's location.
func FileWait(ctx context.Context, path string) (Unlock, error) {
	return waitForLock(ctx, path, func() (Unlock, error) { return tryFile(path, path) })
}

func tryFile(lockPath, label string) (Unlock, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: codebox chooses the lock file.
	if err != nil {
		return nil, fmt.Errorf("opening lock file: %w", err)
	}

	// G115: Fd() returns uintptr but flock(2) takes an int fd; a descriptor
	// from a just-opened file is always well within int range.
	fd := int(f.Fd()) //nolint:gosec // See note above.

	// Non-blocking: report the conflict rather than hanging with no output.
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		closeErr := f.Close()

		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.Join(fmt.Errorf("%w: %s", ErrLocked, label), closeErr)
		}

		return nil, errors.Join(fmt.Errorf("locking %s: %w", lockPath, err), closeErr)
	}

	// Unlock is idempotent so a caller that releases early can still run its
	// deferred release without producing a spurious error.
	return sync.OnceValue(func() error {
		return errors.Join(unix.Flock(fd, unix.LOCK_UN), f.Close())
	}), nil
}

// BoxWait acquires a box's lock, retrying while another codebox process
// holds it, until ctx is done.
//
// Box fails fast, which is right for a command the user just typed. This is
// for work that must happen once the box is free.
func BoxWait(ctx context.Context, name string) (Unlock, error) {
	return waitForLock(ctx, name, func() (Unlock, error) { return Box(name) })
}

// SSHConfig takes the lock on codebox's shared SSH configuration, waiting
// while another codebox process holds it, until ctx is done.
//
// <dataDir>/ssh_config holds every box's entry, and the edits to it -- and to
// ~/.ssh/config -- are read-modify-write. Per-box locks do not cover it, so
// two commands on different boxes could each read it, add their own entry,
// and the second write drop the first's.
func SSHConfig(ctx context.Context, dataDir string) (Unlock, error) {
	const file = "ssh_config.lock"

	return waitForLock(ctx, "ssh_config", func() (Unlock, error) {
		return tryLock(filepath.Join(dataDir, dataDirLocks), file, "ssh_config")
	})
}

// mutagenLockFile is the lock on a data directory's mutagen daemon.
const mutagenLockFile = "mutagen_daemon.lock"

// Mutagen takes the lock on a data directory's mutagen daemon, failing at
// once with ErrLocked if another codebox process holds it.
//
// The daemon is stopped once it has no file sync session left, and only
// under this lock; a command that creates sessions holds it until it has, so
// that the daemon is not stopped, for having none yet, under it.
func Mutagen(dataDir string) (Unlock, error) {
	return tryLock(filepath.Join(dataDir, dataDirLocks), mutagenLockFile, "file sync's mutagen daemon")
}

// MutagenWait is Mutagen, but waits while another codebox process holds the
// lock, until ctx is done.
func MutagenWait(ctx context.Context, dataDir string) (Unlock, error) {
	return waitForLock(ctx, "file sync's mutagen daemon", func() (Unlock, error) { return Mutagen(dataDir) })
}

// waitForLock retries try while the lock is held elsewhere, until ctx is done.
func waitForLock(ctx context.Context, label string, try func() (Unlock, error)) (Unlock, error) {
	const (
		initialBackoff = 10 * time.Millisecond
		maxBackoff     = 250 * time.Millisecond
	)

	backoff := initialBackoff

	for {
		unlock, err := try()
		if !errors.Is(err, ErrLocked) {
			return unlock, err
		}

		// Jitter keeps waiters from retrying in lockstep.
		wait := backoff/2 + rand.N(backoff) //nolint:gosec // G404: jitter needs no cryptographic randomness.

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for the lock on %s: %w", label, errors.Join(err, ctx.Err()))
		case <-time.After(wait):
		}

		backoff = min(backoff*2, maxBackoff)
	}
}
