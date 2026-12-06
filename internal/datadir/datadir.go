// Package datadir resolves paths inside the codebox data directory.
package datadir

import (
	"os"
	"path/filepath"

	"github.com/plombardi89/codebox/internal/boxname"
)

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
	if err := boxname.Validate(name); err != nil {
		return err
	}

	return os.MkdirAll(SSHDir(dataDir, name), 0o700)
}

// RemoveBoxDir removes the named box directory entirely.
//
// Commands validate names before they get here; this checks again because
// os.RemoveAll is the irreversible sink. filepath.Join cleans "..", so an
// unchecked name such as "../.." would delete far outside the data directory.
func RemoveBoxDir(dataDir, name string) error {
	if err := boxname.Validate(name); err != nil {
		return err
	}

	return os.RemoveAll(BoxDir(dataDir, name))
}
