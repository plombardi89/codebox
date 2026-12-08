package state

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

// lockDirName holds per-box lock files.
//
// Locks live beside the box directories rather than inside them so that
// acquiring a lock does not create a box directory for a box that may never
// exist, and so that deleting a box does not remove the file its own lock is
// held on. It holds no state file, so ListAll passes over it, and a box name
// cannot start with a dot, so no box can collide with it.
const lockDirName = ".locks"

// ErrLocked is returned when another codebox process holds a box's lock.
var ErrLocked = errors.New("another codebox process is operating on this box")

// Unlock releases a box lock. It is safe to call more than once.
type Unlock func() error

// LockBox acquires an exclusive advisory lock for a box.
//
// Without this, two concurrent `codebox up mybox` invocations both observe "no
// state", both create a cloud VM, and the second Save overwrites the first
// box's resource IDs, orphaning a running instance that codebox can no longer
// see or delete.
//
// The lock is advisory and cooperative: it only excludes other codebox
// processes. It is released when Unlock is called or when the process exits,
// so a crash cannot leave a box permanently locked.
func LockBox(dataDir, name string) (Unlock, error) {
	return tryLock(dataDir, name+".lock", name)
}

// tryLock takes an exclusive, non-blocking flock on <dataDir>/.locks/<file>.
// label names what is locked in ErrLocked.
func tryLock(dataDir, file, label string) (Unlock, error) {
	lockDir := filepath.Join(dataDir, lockDirName)
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating lock directory: %w", err)
	}

	lockPath := filepath.Join(lockDir, file)

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: path is derived from a validated box name.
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
	var (
		once      sync.Once
		unlockErr error
	)

	return func() error {
		once.Do(func() {
			// Closing the descriptor releases the flock; unlocking first
			// makes the intent explicit and surfaces errors separately.
			unlockErr = errors.Join(unix.Flock(fd, unix.LOCK_UN), f.Close())
		})

		return unlockErr
	}, nil
}

// LockBoxWait acquires a box's lock, retrying while another codebox process
// holds it, until ctx is done.
//
// LockBox fails fast, which is right for a command the user just typed. This
// is for work that must happen once the box is free, such as revoking a
// temporary firewall grant after its time limit.
func LockBoxWait(ctx context.Context, dataDir, name string) (Unlock, error) {
	return waitForLock(ctx, name, func() (Unlock, error) { return LockBox(dataDir, name) })
}

// LockSSHConfig takes the lock on codebox's shared SSH configuration, waiting
// while another codebox process holds it, until ctx is done.
//
// <dataDir>/ssh_config holds every box's entry, and the edits to it -- and to
// ~/.ssh/config -- are read-modify-write. Per-box locks do not cover it, so
// two commands on different boxes could each read it, add their own entry,
// and the second write drop the first's.
func LockSSHConfig(ctx context.Context, dataDir string) (Unlock, error) {
	// Box names cannot contain "_", so this cannot collide with a box's lock.
	const file = "ssh_config.lock"

	return waitForLock(ctx, "ssh_config", func() (Unlock, error) { return tryLock(dataDir, file, "ssh_config") })
}

// LockSync takes the lock on a data directory's shared state, waiting while
// another codebox process holds it, until ctx is done.
//
// Commands sync the data directory with the repository it is shared through
// before and after they run, and git keeps one index: two at once would
// stage, commit or move the branch under each other. It is taken before any
// box's lock, never while one is held, so that no two commands wait on each
// other.
func LockSync(ctx context.Context, dataDir string) (Unlock, error) {
	// Box names cannot contain "_", so this cannot collide with a box's lock.
	const file = "state_sync.lock"

	return waitForLock(ctx, "the shared state", func() (Unlock, error) { return tryLock(dataDir, file, "the shared state") })
}

// mutagenLockFile is the lock on a data directory's mutagen daemon. Box
// names cannot contain "_", so it cannot be a box's lock.
const mutagenLockFile = "mutagen_daemon.lock"

// LockMutagen takes the lock on a data directory's mutagen daemon, failing at
// once with ErrLocked if another codebox process holds it.
//
// The daemon is stopped once it has no file sync session left, and only
// under this lock; a command that creates sessions holds it until it has, so
// that the daemon is not stopped, for having none yet, under it.
func LockMutagen(dataDir string) (Unlock, error) {
	return tryLock(dataDir, mutagenLockFile, "file sync's mutagen daemon")
}

// LockMutagenWait is LockMutagen, but waits while another codebox process
// holds the lock, until ctx is done.
func LockMutagenWait(ctx context.Context, dataDir string) (Unlock, error) {
	return waitForLock(ctx, "file sync's mutagen daemon", func() (Unlock, error) { return LockMutagen(dataDir) })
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
