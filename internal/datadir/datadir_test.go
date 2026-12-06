package datadir_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/plombardi89/codebox/internal/datadir"
)

func TestEnsureBoxDir(t *testing.T) {
	root := t.TempDir()

	if err := datadir.EnsureBoxDir(root, "testbox"); err != nil {
		t.Fatalf("EnsureBoxDir failed: %v", err)
	}

	for _, dir := range []string{datadir.BoxDir(root, "testbox"), datadir.SSHDir(root, "testbox")} {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("%s does not exist: %v", dir, err)
		}

		if !fi.IsDir() {
			t.Errorf("%s is not a directory", dir)
		}

		if perm := fi.Mode().Perm(); perm != 0o700 {
			t.Errorf("%s permissions = %o, want 0700", dir, perm)
		}
	}
}

// TestRemoveBoxDir_RefusesPathTraversal is the regression test for the
// arbitrary-delete vulnerability: RemoveBoxDir wraps os.RemoveAll, and
// filepath.Join cleans "..", so an unvalidated name escaped the data
// directory. `codebox down ../.. --delete-local-storage` deleted the parent.
func TestRemoveBoxDir_RefusesPathTraversal(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")

	// A sibling of the data directory that must survive every attack below.
	bystander := filepath.Join(root, "important")
	if err := os.MkdirAll(bystander, 0o700); err != nil {
		t.Fatalf("creating bystander dir: %v", err)
	}

	if err := os.WriteFile(filepath.Join(bystander, "keep.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatalf("writing bystander file: %v", err)
	}

	if err := datadir.EnsureBoxDir(dataDir, "realbox"); err != nil {
		t.Fatalf("EnsureBoxDir: %v", err)
	}

	attacks := []string{"..", ".", "../..", "../important", "/etc", "", "foo/bar", "../../root"}

	for _, name := range attacks {
		if err := datadir.RemoveBoxDir(dataDir, name); err == nil {
			t.Errorf("RemoveBoxDir(%q) = nil, want an error: this escapes the data directory", name)
		}
	}

	// The bystander and the real box must both be untouched.
	if _, err := os.Stat(filepath.Join(bystander, "keep.txt")); err != nil {
		t.Fatalf("bystander file was destroyed by a traversal attack: %v", err)
	}

	if _, err := os.Stat(datadir.BoxDir(dataDir, "realbox")); err != nil {
		t.Fatalf("real box directory was destroyed: %v", err)
	}

	// A legitimate name must still work.
	if err := datadir.RemoveBoxDir(dataDir, "realbox"); err != nil {
		t.Fatalf("RemoveBoxDir(%q) = %v, want nil", "realbox", err)
	}

	if _, err := os.Stat(datadir.BoxDir(dataDir, "realbox")); !os.IsNotExist(err) {
		t.Error("RemoveBoxDir did not remove the box directory")
	}
}

func TestEnsureBoxDir_RefusesPathTraversal(t *testing.T) {
	dataDir := t.TempDir()

	for _, name := range []string{"..", "../evil", "/tmp/evil", "", "foo/bar"} {
		if err := datadir.EnsureBoxDir(dataDir, name); err == nil {
			t.Errorf("EnsureBoxDir(%q) = nil, want an error", name)
		}
	}
}
