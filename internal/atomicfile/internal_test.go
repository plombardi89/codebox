package atomicfile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// stubDirSync makes directory syncs fail with err for the test's duration.
func stubDirSync(t *testing.T, err error) {
	t.Helper()

	orig := syncFile
	syncFile = func(f *os.File) error {
		if info, statErr := f.Stat(); statErr == nil && info.IsDir() {
			return err
		}

		return orig(f)
	}

	t.Cleanup(func() { syncFile = orig })
}

// TestWrite_ToleratesFilesystemsWithoutDirectorySync covers network and FUSE
// mounts, which reject fsync on a directory: the rename has already replaced
// the file, so reporting failure would misdescribe a successful write.
func TestWrite_ToleratesFilesystemsWithoutDirectorySync(t *testing.T) {
	stubDirSync(t, syscall.EINVAL)

	path := filepath.Join(t.TempDir(), "state.json")

	if err := Write(path, []byte("data"), 0o600); err != nil {
		t.Fatalf("Write: %v", err)
	}
}

func TestWrite_ReportsRealDirectorySyncFailures(t *testing.T) {
	stubDirSync(t, syscall.EIO)

	path := filepath.Join(t.TempDir(), "state.json")

	if err := Write(path, []byte("data"), 0o600); err == nil {
		t.Fatal("Write hid an I/O error from the directory sync")
	}
}
