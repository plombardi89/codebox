package state

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// lockFileName is the advisory lock guarding a single box directory.
const lockFileName = ".lock"

// ErrLocked is returned when another codebox process holds a box's lock.
var ErrLocked = errors.New("another codebox process is operating on this box")

// Unlock releases a box lock.
type Unlock func() error

// LockBox acquires an exclusive advisory lock on a box directory.
//
// Without this, two concurrent `codebox up mybox` invocations both observe "no
// state", both create a cloud VM, and the second Save overwrites the first
// box's resource IDs, orphaning a running instance that codebox can no longer
// see or delete.
//
// The lock is advisory and cooperative: it only excludes other codebox
// processes. It is released when Unlock is called or when the process exits,
// so a crash cannot leave a box permanently locked.
func LockBox(boxDir string) (Unlock, error) {
	if err := os.MkdirAll(boxDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating box directory: %w", err)
	}

	lockPath := filepath.Join(boxDir, lockFileName)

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
			return nil, errors.Join(fmt.Errorf("%w: %s", ErrLocked, boxDir), closeErr)
		}

		return nil, errors.Join(fmt.Errorf("locking %s: %w", lockPath, err), closeErr)
	}

	// Unlock is idempotent: callers that must release the lock early (for
	// example before deleting the directory that contains it) still run their
	// deferred release, and that second call must be a harmless no-op.
	var once sync.Once

	var unlockErr error

	return func() error {
		once.Do(func() {
			// Closing the descriptor releases the flock; unlocking first
			// makes the intent explicit and surfaces errors separately.
			unlockErr = errors.Join(unix.Flock(fd, unix.LOCK_UN), f.Close())
		})

		return unlockErr
	}, nil
}
