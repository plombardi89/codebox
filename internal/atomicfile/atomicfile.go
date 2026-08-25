// Package atomicfile writes files atomically and durably.
//
// A plain os.WriteFile truncates the destination before writing, so an
// interrupted write destroys the previous contents. That is unacceptable for
// the files codebox manages: state.json is the only record of a running cloud
// VM's resource IDs, and ~/.ssh/config belongs to the user.
//
// Write instead creates a temporary file in the same directory, flushes it to
// stable storage, and renames it over the destination. Rename is atomic within
// a filesystem, so a reader sees either the old contents or the new ones and
// never a partial write. The parent directory is flushed afterwards so the
// rename itself survives a crash.
package atomicfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Write atomically writes data to path, creating it with perm if it does not
// exist and replacing it otherwise.
//
// Unlike os.WriteFile, perm is applied even when the file already exists,
// because the temporary file is always newly created.
func Write(path string, data []byte, perm os.FileMode) error {
	// Resolve symlinks so the rename replaces the file the link points at
	// rather than the link itself. Dotfile managers commonly symlink
	// ~/.ssh/config into a tracked directory, and replacing the link would
	// silently detach it from that repository.
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("resolving %s: %w", path, err)
	}

	dir := filepath.Dir(path)

	// The temp file must share a directory with the destination: rename is
	// only atomic within a single filesystem. The leading dot keeps a
	// half-written file from being picked up by directory scans such as
	// state.ListAll.
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("creating temp file in %s: %w", dir, err)
	}

	tmpName := tmp.Name()

	if err := writeAndClose(tmp, data, perm); err != nil {
		return errors.Join(err, os.Remove(tmpName))
	}

	if err := os.Rename(tmpName, path); err != nil {
		return errors.Join(fmt.Errorf("renaming %s to %s: %w", tmpName, path, err), os.Remove(tmpName))
	}

	// Without this the rename can be lost on power failure even though the
	// file contents were flushed.
	return syncDir(dir)
}

// writeAndClose writes data to f, flushes it, applies perm, and closes f.
// f is closed on every path, including errors.
func writeAndClose(f *os.File, data []byte, perm os.FileMode) error {
	if _, err := f.Write(data); err != nil {
		return errors.Join(fmt.Errorf("writing temp file: %w", err), f.Close())
	}

	// Flush before the rename so a crash cannot expose a renamed-but-empty
	// file, which is the failure mode that loses cloud resource IDs.
	if err := f.Sync(); err != nil {
		return errors.Join(fmt.Errorf("syncing temp file: %w", err), f.Close())
	}

	// os.CreateTemp always uses 0600, so the caller's mode is applied here.
	if err := f.Chmod(perm); err != nil {
		return errors.Join(fmt.Errorf("setting permissions on temp file: %w", err), f.Close())
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("closing temp file: %w", err)
	}

	return nil
}

// syncDir flushes a directory entry so that a completed rename is durable.
func syncDir(dir string) error {
	// G304: dir is the parent of a caller-supplied destination path.
	d, err := os.Open(dir) //nolint:gosec // Opening a directory to fsync it; no user-controlled inclusion.
	if err != nil {
		return fmt.Errorf("opening %s to sync: %w", dir, err)
	}

	if err := d.Sync(); err != nil {
		return errors.Join(fmt.Errorf("syncing directory %s: %w", dir, err), d.Close())
	}

	if err := d.Close(); err != nil {
		return fmt.Errorf("closing directory %s: %w", dir, err)
	}

	return nil
}
