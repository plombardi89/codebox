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
	"syscall"
)

// Write atomically writes data to path, creating it with perm if it does not
// exist and replacing it otherwise.
//
// Unlike os.WriteFile, perm is applied even when the file already exists,
// because the temporary file is always newly created. When running as root,
// an existing file's owner is preserved, so that 'sudo codebox' does not hand
// a user's ~/.ssh/config to root.
func Write(path string, data []byte, perm os.FileMode) error {
	// Resolve symlinks so the rename replaces the file the link points at
	// rather than the link itself. Dotfile managers commonly symlink
	// ~/.ssh/config into a tracked directory, and replacing the link would
	// silently detach it from that repository.
	path, err := resolveTarget(path)
	if err != nil {
		return err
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

	if err := writeAndClose(tmp, data, perm, ownerOf(path)); err != nil {
		return errors.Join(err, os.Remove(tmpName))
	}

	if err := os.Rename(tmpName, path); err != nil {
		return errors.Join(fmt.Errorf("renaming %s to %s: %w", tmpName, path, err), os.Remove(tmpName))
	}

	// Without this the rename can be lost on power failure even though the
	// file contents were flushed.
	return syncDir(dir)
}

// maxSymlinks bounds symlink resolution, as the kernel does, so a loop is an
// error rather than a hang.
const maxSymlinks = 40

// resolveTarget follows symlinks from path to the file they lead to, which
// need not exist yet.
//
// filepath.EvalSymlinks fails on a dangling link, and falling back to the
// link's own path made the rename replace the link with a regular file -- a
// dotfile-managed ~/.ssh/config whose target had not been created yet was
// silently detached from its repository.
func resolveTarget(path string) (string, error) {
	for range maxSymlinks {
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return path, nil
		}

		if err != nil {
			return "", fmt.Errorf("resolving %s: %w", path, err)
		}

		if info.Mode()&fs.ModeSymlink == 0 {
			return path, nil
		}

		target, err := os.Readlink(path)
		if err != nil {
			return "", fmt.Errorf("resolving %s: %w", path, err)
		}

		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}

		path = target
	}

	return "", fmt.Errorf("resolving %s: too many levels of symbolic links", path)
}

// owner identifies a file's owner, or is nil when it should not be changed.
type owner struct{ uid, gid int }

// ownerOf returns the owner to give the replacement for path. Only root can
// give a file away, and only an existing file has an owner to keep.
func ownerOf(path string) *owner {
	if os.Geteuid() != 0 {
		return nil
	}

	info, err := os.Stat(path)
	if err != nil {
		return nil
	}

	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}

	return &owner{uid: int(st.Uid), gid: int(st.Gid)}
}

// writeAndClose writes data to f, flushes it, applies perm and own, and
// closes f. f is closed on every path, including errors.
func writeAndClose(f *os.File, data []byte, perm os.FileMode, own *owner) error {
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

	if own != nil {
		if err := f.Chown(own.uid, own.gid); err != nil {
			return errors.Join(fmt.Errorf("setting the owner of temp file: %w", err), f.Close())
		}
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

	// Some filesystems -- network and FUSE mounts among them -- cannot sync a
	// directory. The rename has already happened by now, so failing would
	// report a write that succeeded as one that did not.
	if err := syncFile(d); err != nil && !unsupportedSync(err) {
		return errors.Join(fmt.Errorf("syncing directory %s: %w", dir, err), d.Close())
	}

	if err := d.Close(); err != nil {
		return fmt.Errorf("closing directory %s: %w", dir, err)
	}

	return nil
}

// syncFile flushes a file. A variable so tests can simulate filesystems.
//
//nolint:gochecknoglobals // Test seam.
var syncFile = (*os.File).Sync

// unsupportedSync reports whether a sync failed because the filesystem does
// not support it, rather than because data could not be written.
func unsupportedSync(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP)
}
