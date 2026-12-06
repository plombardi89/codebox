package atomicfile_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/plombardi89/codebox/internal/atomicfile"
)

func TestWrite_ReplacesExistingFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "f.txt")

	// The first write creates the file. The second, shorter one must fully
	// replace it, not overlay it.
	for _, contents := range []string{"old contents that are much longer", "new"} {
		if err := atomicfile.Write(path, []byte(contents), 0o600); err != nil {
			t.Fatalf("Write: %v", err)
		}

		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading back: %v", err)
		}

		if string(got) != contents {
			t.Errorf("contents = %q, want %q", got, contents)
		}
	}
}

// TestWrite_AppliesPermsToExistingFile documents the difference from
// os.WriteFile, whose perm argument is ignored when the file already exists.
// sshkey relies on this to tighten a key that was previously world-readable.
// The file is seeded 0600 and written 0644 because os.CreateTemp already
// creates 0600: asking for 0600 would pass even if perm were never applied.
func TestWrite_AppliesPermsToExistingFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "perms.txt")

	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatalf("seeding file: %v", err)
	}

	if err := atomicfile.Write(path, []byte("new"), 0o644); err != nil {
		t.Fatalf("Write: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Errorf("perm = %04o, want 0644", perm)
	}
}

// TestWrite_LeavesNoTempFiles guards against a temporary file being left
// beside the destination -- in ~/.ssh or a box directory -- by every write.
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

	if os.Geteuid() == 0 {
		t.Skip("root can create files in a read-only directory")
	}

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
