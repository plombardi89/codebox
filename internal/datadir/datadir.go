// Package datadir resolves paths inside the codebox data directory.
package datadir

import (
	"fmt"
	"os"
	"path/filepath"
)

// ErrUnsafeName is returned when a box name would resolve outside the data
// directory.
var ErrUnsafeName = fmt.Errorf("unsafe box name")

// checkedBoxDir resolves a box directory and verifies that it is a direct
// child of dataDir.
//
// Command arguments are validated by internal/boxname before reaching here.
// This is a deliberately narrow second check, covering only the irreversible
// sink: filepath.Join cleans "..", so an unchecked name such as "../.."
// resolves far outside the data directory and os.RemoveAll would act on it.
//
// It is not a general guarantee. BoxDir, SSHDir and state.LockBox all join a
// name without this check and rely on validation at the command boundary; they
// only ever create or read, so a bad name there is a failed operation rather
// than a destroyed tree.
func checkedBoxDir(dataDir, name string) (string, error) {
	// Rejects "", ".", "..", absolute paths, and any name containing a
	// separator or parent reference.
	if !filepath.IsLocal(name) {
		return "", fmt.Errorf("%w: %q", ErrUnsafeName, name)
	}

	target := filepath.Join(dataDir, name)

	// A valid box directory is always exactly one level below dataDir.
	if filepath.Dir(target) != filepath.Clean(dataDir) {
		return "", fmt.Errorf("%w: %q escapes the data directory", ErrUnsafeName, name)
	}

	return target, nil
}

// BoxDir returns the path to a named box directory.
func BoxDir(dataDir, name string) string {
	return filepath.Join(dataDir, name)
}

// SSHDir returns the path to a box's ssh directory.
func SSHDir(dataDir, name string) string {
	return filepath.Join(dataDir, name, "ssh")
}

// EnsureBoxDir creates the box directory tree (including ssh/) with mode 0700.
func EnsureBoxDir(dataDir, name string) error {
	if _, err := checkedBoxDir(dataDir, name); err != nil {
		return err
	}

	return os.MkdirAll(SSHDir(dataDir, name), 0o700)
}

// RemoveBoxDir removes the named box directory entirely.
//
// It refuses to act on a name that does not resolve to a direct child of
// dataDir, so that a malformed name cannot turn this into an arbitrary
// recursive delete.
func RemoveBoxDir(dataDir, name string) error {
	target, err := checkedBoxDir(dataDir, name)
	if err != nil {
		return err
	}

	return os.RemoveAll(target)
}
