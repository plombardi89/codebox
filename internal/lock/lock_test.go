package lock_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/lock"
)

// home gives the test a home directory of its own, where box locks are kept.
func home(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	t.Setenv("HOME", dir)

	return dir
}

// TestBox_ExcludesSecondHolder is the guarantee that keeps two concurrent
// 'codebox up mybox' runs from each creating a box.
func TestBox_ExcludesSecondHolder(t *testing.T) {
	home(t)

	unlock, err := lock.Box("mybox")
	if err != nil {
		t.Fatalf("first Box: %v", err)
	}

	// flock locks belong to an open file description, and Box opens the
	// lock file afresh, so a second acquisition conflicts even within one
	// process. It must fail rather than succeed silently or block forever.
	if _, err := lock.Box("mybox"); !errors.Is(err, lock.ErrLocked) {
		t.Errorf("second Box on a held lock: error = %v, want ErrLocked", err)
	}

	// Another box's lock is another lock.
	other, err := lock.Box("other")
	if err != nil {
		t.Errorf("Box of another box: %v", err)
	} else if err := other(); err != nil {
		t.Errorf("unlock: %v", err)
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}
}

// TestBox_IsTheUsers: a box is its provider's, not a data directory's, so
// its lock is in one place for the user, owner-only, whichever data
// directory a command uses.
func TestBox_IsTheUsers(t *testing.T) {
	dir := home(t)

	unlock, err := lock.Box("mybox")
	if err != nil {
		t.Fatalf("Box: %v", err)
	}

	t.Cleanup(func() {
		if err := unlock(); err != nil {
			t.Errorf("unlock: %v", err)
		}
	})

	want := filepath.Join(dir, ".cache", "codebox", "locks")

	if got, err := lock.BoxDir(); err != nil || got != want {
		t.Errorf("BoxDir = %q, %v; want %q", got, err, want)
	}

	info, err := os.Stat(want)
	if err != nil {
		t.Fatalf("lock directory was not created: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("lock directory mode = %o, want 0700", perm)
	}
}

func TestBox_UnlockIsIdempotent(t *testing.T) {
	home(t)

	unlock, err := lock.Box("mybox")
	if err != nil {
		t.Fatalf("Box: %v", err)
	}

	if err := unlock(); err != nil {
		t.Fatalf("first unlock: %v", err)
	}

	if err := unlock(); err != nil {
		t.Errorf("second unlock: %v", err)
	}

	again, err := lock.Box("mybox")
	if err != nil {
		t.Fatalf("Box after unlock: %v", err)
	}

	if err := again(); err != nil {
		t.Errorf("unlock: %v", err)
	}
}

func TestBoxWait_AcquiresOnceReleased(t *testing.T) {
	home(t)

	unlock, err := lock.Box("mybox")
	if err != nil {
		t.Fatalf("Box: %v", err)
	}

	go func() {
		time.Sleep(50 * time.Millisecond)

		if err := unlock(); err != nil {
			t.Errorf("unlock: %v", err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	second, err := lock.BoxWait(ctx, "mybox")
	if err != nil {
		t.Fatalf("BoxWait: %v", err)
	}

	if err := second(); err != nil {
		t.Errorf("unlock: %v", err)
	}
}

func TestBoxWait_GivesUpWhenTheContextEnds(t *testing.T) {
	home(t)

	unlock, err := lock.Box("mybox")
	if err != nil {
		t.Fatalf("Box: %v", err)
	}

	t.Cleanup(func() { _ = unlock() })

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err = lock.BoxWait(ctx, "mybox")
	if !errors.Is(err, lock.ErrLocked) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("BoxWait = %v, want ErrLocked and the deadline", err)
	}
}

// TestSSHConfig_Excludes: the edits to a data directory's ssh_config are
// serialized, by a lock of the data directory's own, apart from any box's.
func TestSSHConfig_Excludes(t *testing.T) {
	home(t)

	dataDir := t.TempDir()

	unlock, err := lock.SSHConfig(context.Background(), dataDir)
	if err != nil {
		t.Fatalf("SSHConfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	if _, err := lock.SSHConfig(ctx, dataDir); !errors.Is(err, lock.ErrLocked) {
		t.Errorf("second SSHConfig = %v, want ErrLocked", err)
	}

	// Another data directory's is another lock.
	other, err := lock.SSHConfig(context.Background(), t.TempDir())
	if err != nil {
		t.Errorf("another data directory's SSHConfig: %v", err)
	} else if err := other(); err != nil {
		t.Errorf("unlock: %v", err)
	}

	// A box's lock is another lock.
	boxUnlock, err := lock.Box("mybox")
	if err != nil {
		t.Errorf("Box while ssh_config is locked: %v", err)
	} else if err := boxUnlock(); err != nil {
		t.Errorf("unlock: %v", err)
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dataDir, ".locks", "ssh_config.lock")); err != nil {
		t.Errorf("the lock is not in the data directory: %v", err)
	}

	again, err := lock.SSHConfig(context.Background(), dataDir)
	if err != nil {
		t.Fatalf("SSHConfig after unlock: %v", err)
	}

	if err := again(); err != nil {
		t.Errorf("unlock: %v", err)
	}
}

func TestMutagen(t *testing.T) {
	home(t)

	dataDir := t.TempDir()

	unlock, err := lock.MutagenWait(context.Background(), dataDir)
	if err != nil {
		t.Fatalf("MutagenWait: %v", err)
	}

	if _, err := lock.Mutagen(dataDir); !errors.Is(err, lock.ErrLocked) {
		t.Errorf("Mutagen while held = %v, want ErrLocked", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	if _, err := lock.MutagenWait(ctx, dataDir); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("MutagenWait while held = %v, want the deadline", err)
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	again, err := lock.Mutagen(dataDir)
	if err != nil {
		t.Fatalf("Mutagen after unlock: %v", err)
	}

	if err := again(); err != nil {
		t.Errorf("unlock: %v", err)
	}
}
