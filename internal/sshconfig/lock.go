package sshconfig

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/plombardi89/codebox/internal/state"
)

// userConfigLockSuffix names the lock file beside the user's SSH config.
const userConfigLockSuffix = ".codebox-lock"

// lockUserConfig takes an exclusive lock on the user's SSH config at path,
// waiting while another codebox process holds it, until ctx is done.
//
// Every data directory edits the same ~/.ssh/config, but the lock on the
// shared SSH configuration is one data directory's own. Under it alone, two
// data directories could each read the file, add their Include, and the later
// rename drop the earlier one's. This lock is the same for every data
// directory. It is taken on a file of its own beside the config, since each
// edit replaces the config with a new file, which a lock on the old one would
// not cover.
//
// Like the state package's locks it is an advisory flock, released by Unlock
// or when the process exits.
func lockUserConfig(ctx context.Context, path string) (state.Unlock, error) {
	const (
		initialBackoff = 10 * time.Millisecond
		maxBackoff     = 250 * time.Millisecond
	)

	lockPath := path + userConfigLockSuffix

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, configPerm) //nolint:gosec // G304: beside the user's own SSH config.
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", lockPath, err)
	}

	// G115: Fd() returns uintptr but flock(2) takes an int fd; a descriptor
	// from a just-opened file is always well within int range.
	fd := int(f.Fd()) //nolint:gosec // See note above.

	for backoff := initialBackoff; ; backoff = min(backoff*2, maxBackoff) {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}

		if !errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.Join(fmt.Errorf("locking %s: %w", lockPath, err), f.Close())
		}

		// Jitter keeps waiters from retrying in lockstep.
		wait := backoff/2 + rand.N(backoff) //nolint:gosec // G404: jitter needs no cryptographic randomness.

		select {
		case <-ctx.Done():
			return nil, errors.Join(fmt.Errorf("waiting for another codebox process to finish editing %s: %w",
				path, ctx.Err()), f.Close())
		case <-time.After(wait):
		}
	}

	var (
		once      sync.Once
		unlockErr error
	)

	return func() error {
		once.Do(func() {
			unlockErr = errors.Join(unix.Flock(fd, unix.LOCK_UN), f.Close())
		})

		return unlockErr
	}, nil
}
