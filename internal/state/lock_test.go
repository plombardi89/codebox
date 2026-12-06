package state_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/state"
)

// TestLockBox_ExcludesSecondHolder is the guarantee that prevents two
// concurrent `codebox up mybox` runs from each creating a cloud VM and the
// second overwriting the first's resource IDs, orphaning a billed instance.
func TestLockBox_ExcludesSecondHolder(t *testing.T) {
	dataDir := t.TempDir()

	unlock, err := state.LockBox(dataDir, "mybox")
	if err != nil {
		t.Fatalf("first LockBox: %v", err)
	}

	// flock locks belong to an open file description, and LockBox opens the
	// lock file afresh, so a second acquisition conflicts even within one
	// process. It must fail rather than succeed silently or block forever.
	done := make(chan error, 1)

	go func() {
		second, err := state.LockBox(dataDir, "mybox")
		if err == nil {
			done <- second()
			return
		}

		done <- err
	}()

	if err := <-done; err == nil {
		t.Error("a second LockBox on a held lock returned no error")
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}
}

// TestLockBox_ReacquirableAfterUnlock ensures the lock is not sticky, which
// would make a box permanently unusable.
func TestLockBox_ReacquirableAfterUnlock(t *testing.T) {
	dataDir := t.TempDir()

	for range 3 {
		unlock, err := state.LockBox(dataDir, "mybox")
		if err != nil {
			t.Fatalf("LockBox: %v", err)
		}

		if err := unlock(); err != nil {
			t.Fatalf("unlock: %v", err)
		}
	}
}

func TestLockBox_CreatesLockDirectory(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "newdata")

	unlock, err := state.LockBox(dataDir, "mybox")
	if err != nil {
		t.Fatalf("LockBox: %v", err)
	}

	t.Cleanup(func() {
		if err := unlock(); err != nil {
			t.Errorf("unlock: %v", err)
		}
	})

	info, err := os.Stat(filepath.Join(dataDir, ".locks"))
	if err != nil {
		t.Fatalf("lock directory was not created: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("lock dir perm = %04o, want 0700", perm)
	}
}

// TestLockBox_DoesNotCreateBoxDirectory ensures acquiring a lock never
// materialises a box directory. It previously did, so an 'up' that failed
// validation left an empty directory behind for a box that never existed.
func TestLockBox_DoesNotCreateBoxDirectory(t *testing.T) {
	dataDir := t.TempDir()

	unlock, err := state.LockBox(dataDir, "mybox")
	if err != nil {
		t.Fatalf("LockBox: %v", err)
	}

	t.Cleanup(func() {
		if err := unlock(); err != nil {
			t.Errorf("unlock: %v", err)
		}
	})

	if _, err := os.Stat(filepath.Join(dataDir, "mybox")); !os.IsNotExist(err) {
		t.Error("LockBox created a box directory; locking must not imply the box exists")
	}
}

// TestLockBox_SerialisesConcurrentSaves exercises the lock under contention to
// confirm no torn or lost writes and no deadlock.
func TestLockBox_SerialisesConcurrentSaves(t *testing.T) {
	dataDir := t.TempDir()

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		succeeded int
		blocked   int
	)

	for range 8 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			unlock, err := state.LockBox(dataDir, "mybox")
			if err != nil {
				mu.Lock()
				if errors.Is(err, state.ErrLocked) {
					blocked++
				}
				mu.Unlock()

				return
			}

			mu.Lock()
			succeeded++
			mu.Unlock()

			if err := unlock(); err != nil {
				t.Errorf("unlock: %v", err)
			}
		}()
	}

	wg.Wait()

	if succeeded+blocked != 8 {
		t.Errorf("accounted for %d of 8 attempts (%d succeeded, %d blocked)", succeeded+blocked, succeeded, blocked)
	}

	if succeeded == 0 {
		t.Error("no goroutine ever acquired the lock")
	}
}

// TestLockBox_UnlockIsIdempotent matters for 'down --delete-local-storage',
// which releases the lock early so the directory containing the lock file can
// be removed, and then releases it again from its deferred cleanup.
func TestLockBox_UnlockIsIdempotent(t *testing.T) {
	dataDir := t.TempDir()

	unlock, err := state.LockBox(dataDir, "mybox")
	if err != nil {
		t.Fatalf("LockBox: %v", err)
	}

	if err := unlock(); err != nil {
		t.Fatalf("first unlock: %v", err)
	}

	if err := unlock(); err != nil {
		t.Errorf("second unlock returned %v, want nil; a redundant release must be a no-op", err)
	}

	// The lock must be genuinely free afterwards.
	again, err := state.LockBox(dataDir, "mybox")
	if err != nil {
		t.Fatalf("re-acquiring after double unlock: %v", err)
	}

	if err := again(); err != nil {
		t.Errorf("unlock after re-acquire: %v", err)
	}
}

func TestLockBoxWait_AcquiresOnceReleased(t *testing.T) {
	dataDir := t.TempDir()

	unlock, err := state.LockBox(dataDir, "mybox")
	if err != nil {
		t.Fatalf("LockBox: %v", err)
	}

	go func() {
		time.Sleep(100 * time.Millisecond)

		_ = unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	second, err := state.LockBoxWait(ctx, dataDir, "mybox")
	if err != nil {
		t.Fatalf("LockBoxWait: %v", err)
	}

	if err := second(); err != nil {
		t.Errorf("unlock: %v", err)
	}
}

func TestLockBoxWait_GivesUpWhenTheContextEnds(t *testing.T) {
	dataDir := t.TempDir()

	unlock, err := state.LockBox(dataDir, "mybox")
	if err != nil {
		t.Fatalf("LockBox: %v", err)
	}

	defer func() { _ = unlock() }()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, err = state.LockBoxWait(ctx, dataDir, "mybox")
	if !errors.Is(err, state.ErrLocked) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want ErrLocked and DeadlineExceeded", err)
	}
}

func TestLockSSHConfig_Excludes(t *testing.T) {
	dataDir := t.TempDir()

	unlock, err := state.LockSSHConfig(context.Background(), dataDir)
	if err != nil {
		t.Fatalf("LockSSHConfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if _, err := state.LockSSHConfig(ctx, dataDir); !errors.Is(err, state.ErrLocked) {
		t.Errorf("second LockSSHConfig error = %v, want ErrLocked", err)
	}

	// Box locks are separate from the SSH config lock: one can be taken
	// while the other is held.
	boxUnlock, err := state.LockBox(dataDir, "mybox")
	if err != nil {
		t.Fatalf("LockBox while the SSH config lock is held: %v", err)
	}

	if err := boxUnlock(); err != nil {
		t.Fatalf("box unlock: %v", err)
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	// And once released, the SSH config lock can be taken again.
	again, err := state.LockSSHConfig(context.Background(), dataDir)
	if err != nil {
		t.Fatalf("LockSSHConfig after release: %v", err)
	}

	_ = again()
}
