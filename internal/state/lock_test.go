package state_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
	if _, err := state.LockBox(dataDir, "mybox"); !errors.Is(err, state.ErrLocked) {
		t.Errorf("second LockBox on a held lock: error = %v, want ErrLocked", err)
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}
}

// TestLockBox_DoesNotCreateBoxDirectory ensures acquiring a lock never
// materialises a box directory. It previously did, so an 'up' that failed
// validation left an empty directory behind for a box that never existed. The
// lock directory itself is created, owner-only, along with the data directory.
func TestLockBox_DoesNotCreateBoxDirectory(t *testing.T) {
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

	if _, err := os.Stat(filepath.Join(dataDir, "mybox")); !os.IsNotExist(err) {
		t.Error("LockBox created a box directory; locking must not imply the box exists")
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

// TestLockMutagen: one holder at a time, as the try and the waiting forms
// both see, separate from the other locks, and free again once released.
func TestLockMutagen(t *testing.T) {
	dataDir := t.TempDir()

	unlock, err := state.LockMutagenWait(context.Background(), dataDir)
	if err != nil {
		t.Fatalf("LockMutagenWait: %v", err)
	}

	if _, err := state.LockMutagen(dataDir); !errors.Is(err, state.ErrLocked) {
		t.Errorf("LockMutagen while held: error = %v, want ErrLocked", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if _, err := state.LockMutagenWait(ctx, dataDir); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("LockMutagenWait while held: error = %v, want it to give up when its wait ends", err)
	}

	for _, other := range []func() (state.Unlock, error){
		func() (state.Unlock, error) { return state.LockBox(dataDir, "mybox") },
		func() (state.Unlock, error) { return state.LockSSHConfig(context.Background(), dataDir) },
	} {
		otherUnlock, err := other()
		if err != nil {
			t.Fatalf("another lock while the mutagen daemon's is held: %v", err)
		}

		if err := otherUnlock(); err != nil {
			t.Fatalf("unlock: %v", err)
		}
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	again, err := state.LockMutagen(dataDir)
	if err != nil {
		t.Fatalf("LockMutagen after release: %v", err)
	}

	if err := again(); err != nil {
		t.Errorf("unlock: %v", err)
	}
}
