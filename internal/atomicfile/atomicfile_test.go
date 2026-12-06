package atomicfile_test

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/plombardi89/codebox/internal/atomicfile"
)

func TestWrite_CreatesFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "new.txt")

	if err := atomicfile.Write(path, []byte("hello"), 0o600); err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading back: %v", err)
	}

	if string(got) != "hello" {
		t.Errorf("contents = %q, want %q", got, "hello")
	}
}

func TestWrite_ReplacesExistingFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "existing.txt")

	if err := os.WriteFile(path, []byte("old contents that are much longer"), 0o600); err != nil {
		t.Fatalf("seeding file: %v", err)
	}

	if err := atomicfile.Write(path, []byte("new"), 0o600); err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading back: %v", err)
	}

	// A short write over a long file must fully replace it, not overlay it.
	if string(got) != "new" {
		t.Errorf("contents = %q, want %q", got, "new")
	}
}

// TestWrite_AppliesPermsToExistingFile documents the difference from
// os.WriteFile, whose perm argument is ignored when the file already exists.
// sshkey relies on this to tighten a key that was previously world-readable.
func TestWrite_AppliesPermsToExistingFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "perms.txt")

	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatalf("seeding file: %v", err)
	}

	if err := atomicfile.Write(path, []byte("new"), 0o600); err != nil {
		t.Fatalf("Write: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("perm = %04o, want 0600 (os.WriteFile would have left 0644)", perm)
	}
}

func TestWrite_Permissions(t *testing.T) {
	t.Parallel()

	for _, perm := range []os.FileMode{0o600, 0o644, 0o400} {
		t.Run(perm.String(), func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "f.txt")

			if err := atomicfile.Write(path, []byte("x"), perm); err != nil {
				t.Fatalf("Write: %v", err)
			}

			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat: %v", err)
			}

			if got := info.Mode().Perm(); got != perm {
				t.Errorf("perm = %04o, want %04o", got, perm)
			}
		})
	}
}

// TestWrite_LeavesNoTempFiles guards against accumulating turds in the data
// directory, which state.ListAll would otherwise try to interpret as boxes.
func TestWrite_LeavesNoTempFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	for range 5 {
		if err := atomicfile.Write(path, []byte("{}"), 0o600); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}

	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}

		t.Errorf("directory contains %d entries (%s), want exactly 1", len(entries), strings.Join(names, ", "))
	}
}

// TestWrite_FailureLeavesOriginalIntact is the core guarantee: a failed write
// must never destroy existing contents. os.WriteFile cannot promise this
// because it truncates first.
func TestWrite_FailureLeavesOriginalIntact(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "important.txt")

	const original = "irreplaceable cloud resource ids"

	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatalf("seeding file: %v", err)
	}

	// Make the directory read-only so the temp file cannot be created.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}

	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Logf("restoring dir perms: %v", err)
		}
	})

	if err := atomicfile.Write(path, []byte("replacement"), 0o600); err == nil {
		t.Fatal("Write succeeded on a read-only directory, want an error")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("original file is unreadable after failed write: %v", err)
	}

	if string(got) != original {
		t.Errorf("original contents were destroyed by a failed write: got %q, want %q", got, original)
	}
}

func TestWrite_NonexistentDirectory(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "missing-dir", "f.txt")

	if err := atomicfile.Write(path, []byte("x"), 0o600); err == nil {
		t.Error("Write into a nonexistent directory = nil, want an error")
	}
}

func TestWrite_EmptyData(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "empty.txt")

	if err := atomicfile.Write(path, nil, 0o600); err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading back: %v", err)
	}

	if len(got) != 0 {
		t.Errorf("contents = %q, want empty", got)
	}
}

// TestWrite_ConcurrentWritesProduceCompleteFile verifies the atomicity claim:
// under concurrent writers a reader must always observe one writer's complete
// output, never an interleaving.
func TestWrite_ConcurrentWritesProduceCompleteFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "contended.txt")

	payloads := []string{
		strings.Repeat("a", 4096),
		strings.Repeat("b", 4096),
		strings.Repeat("c", 4096),
	}

	var wg sync.WaitGroup

	for _, p := range payloads {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for range 20 {
				if err := atomicfile.Write(path, []byte(p), 0o600); err != nil {
					t.Errorf("Write: %v", err)
					return
				}
			}
		}()
	}

	wg.Wait()

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading back: %v", err)
	}

	for _, p := range payloads {
		if string(got) == p {
			return
		}
	}

	t.Errorf("file contains a torn write: len=%d, first byte=%q", len(got), got[:1])
}

// TestWrite_FollowsSymlinks covers dotfile-manager setups, where
// ~/.ssh/config is a symlink into a tracked directory. Replacing the link
// itself would silently detach the file from that repository.
func TestWrite_FollowsSymlinks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	target := filepath.Join(dir, "real-config")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatalf("seeding target: %v", err)
	}

	link := filepath.Join(dir, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	if err := atomicfile.Write(link, []byte("updated"), 0o600); err != nil {
		t.Fatalf("Write: %v", err)
	}

	// The link must survive as a link.
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}

	if info.Mode()&os.ModeSymlink == 0 {
		t.Error("the symlink was replaced by a regular file")
	}

	// And the write must have landed on the target.
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("reading target: %v", err)
	}

	if string(got) != "updated" {
		t.Errorf("target contents = %q, want %q", got, "updated")
	}
}

// TestWrite_PreservesADanglingSymlink covers a dotfile-managed config whose
// target does not exist yet: EvalSymlinks failed on the dangling link, and the
// write then replaced the link with a regular file.
func TestWrite_PreservesADanglingSymlink(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	link := filepath.Join(dir, "config")

	if err := os.Symlink("dotfiles-config", link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	if err := atomicfile.Write(link, []byte("created"), 0o600); err != nil {
		t.Fatalf("Write: %v", err)
	}

	info, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}

	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink was replaced by a regular file")
	}

	got, err := os.ReadFile(filepath.Join(dir, "dotfiles-config"))
	if err != nil {
		t.Fatalf("reading target: %v", err)
	}

	if string(got) != "created" {
		t.Errorf("target contents = %q, want %q", got, "created")
	}
}

func TestWrite_RejectsASymlinkLoop(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")

	if err := os.Symlink(b, a); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	if err := os.Symlink(a, b); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := atomicfile.Write(a, []byte("x"), 0o600); err == nil {
		t.Error("Write followed a symlink loop")
	}
}

// TestWrite_PreservesOwnershipAsRoot covers 'sudo codebox': replacing a
// user's ~/.ssh/config left it owned by root, and ssh then refused it.
func TestWrite_PreservesOwnershipAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}

	path := filepath.Join(t.TempDir(), "config")

	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatalf("chown: %v", err)
	}

	if err := atomicfile.Write(path, []byte("new"), 0o600); err != nil {
		t.Fatalf("Write: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 65534 || st.Gid != 65534 {
		t.Errorf("owner changed: %+v", info.Sys())
	}
}
