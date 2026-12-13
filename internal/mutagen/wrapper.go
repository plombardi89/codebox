package mutagen

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/sshconfig"
)

// wrapperPerm is the mode of the bin directory and the ssh and scp in it:
// they decide what the daemon runs, so only their owner may change them.
const wrapperPerm = 0o700

// serverAliveCountMax is how many keepalives in a row ssh may send without an
// answer before it drops the connection.
//
// mutagen passes ServerAliveInterval=10 and ServerAliveCountMax=1, which
// drop a connection that is silent for about 20 seconds -- as one over
// Tailscale can be while it falls back to a relay, ending the sync. ssh
// takes the first value it is given for an option, so this one, ahead of
// mutagen's, wins: about 40 seconds.
const serverAliveCountMax = 3

// binDir is where the ssh and scp the daemon runs are.
func (d *Daemon) binDir() string {
	return filepath.Join(d.dir(), "bin")
}

// writeWrappers writes, in bin, the ssh and scp mutagen's daemon runs. Each
// runs the real one, as found on PATH now, with dataDir's ssh_config as its
// only config file, so the daemon reaches a box through its entry there and
// nothing else, and with enough keepalives to ride out a short silence. One
// that is already as it should be is left alone.
//
// Each is also told, on its command line, to check the box's host key, as
// recorded in dataDir's known_hosts, and nothing else: a session connects
// through the node alias of the box's machine when it was started, and once
// the box's entry names another machine, that alias has no entry, and no
// recorded key, and the session reaches no box.
//
// mutagen has no way to give ssh a config file or options of codebox's
// choosing: it runs whatever ssh and scp are in MUTAGEN_SSH_PATH, which is
// bin, with arguments of its own.
func writeWrappers(bin, dataDir string) error {
	knownHosts, err := sshconfig.QuotePath(sshconfig.KnownHostsPath(dataDir))
	if err != nil {
		return err
	}

	config, err := filepath.Abs(sshconfig.ConfigPath(dataDir))
	if err != nil {
		return fmt.Errorf("resolving the path of ssh_config: %w", err)
	}

	if err := os.MkdirAll(bin, wrapperPerm); err != nil {
		return fmt.Errorf("creating %s: %w", bin, err)
	}

	if err := os.Chmod(bin, wrapperPerm); err != nil {
		return fmt.Errorf("setting the permissions of %s: %w", bin, err)
	}

	for _, tool := range []string{"ssh", "scp"} {
		program, err := realProgram(tool, bin)
		if err != nil {
			return err
		}

		path := filepath.Join(bin, tool)
		script := wrapperScript(program, config, knownHosts)

		if err := writeIfChanged(path, script); err != nil {
			return fmt.Errorf("writing %s, which file sync runs as %s: %w", path, tool, err)
		}
	}

	return nil
}

// realProgram finds tool on PATH, as an absolute path, which must not be the
// wrapper for it in bin: that would run itself.
func realProgram(tool, bin string) (string, error) {
	found, err := exec.LookPath(tool)
	if err != nil {
		return "", fmt.Errorf("finding %s, which file sync runs: %w", tool, err)
	}

	program, err := filepath.Abs(found)
	if err != nil {
		return "", fmt.Errorf("resolving %s: %w", found, err)
	}

	if filepath.Dir(program) == bin {
		return "", fmt.Errorf("the %s on PATH, %s, is the one codebox writes for file sync; take %s out of PATH",
			tool, program, bin)
	}

	return program, nil
}

// wrapperScript is a shell script that runs program with config as its only
// config file, knownHosts, quoted as an OpenSSH option's value, as its only
// known_hosts, checked strictly, the keepalives of serverAliveCountMax, and
// the arguments it was given. scp passes -F and -o on to the ssh it runs.
func wrapperScript(program, config, knownHosts string) []byte {
	return fmt.Appendf(nil, "#!/bin/sh\n# Written by codebox, for the mutagen daemon of its data directory.\n"+
		"exec %s -F %s -o StrictHostKeyChecking=yes -o %s -o GlobalKnownHostsFile=/dev/null "+
		"-o ServerAliveCountMax=%d \"$@\"\n", shellQuote(program), shellQuote(config),
		shellQuote("UserKnownHostsFile="+knownHosts), serverAliveCountMax)
}

// shellQuote quotes s for a POSIX shell, which takes everything between
// single quotes as it is: a single quote in s ends the quoting, is escaped,
// and starts it again.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// writeIfChanged writes content to path, atomically and with wrapperPerm,
// unless path is a file that has them already. Anything else at path, such
// as a symlink, is replaced rather than written through.
func writeIfChanged(path string, content []byte) error {
	info, err := os.Lstat(path)

	switch {
	case errors.Is(err, fs.ErrNotExist):

	case err != nil:
		return err

	case !info.Mode().IsRegular():
		if err := os.Remove(path); err != nil {
			return err
		}

	case info.Mode().Perm() == wrapperPerm:
		// G304: path is in codebox's own data directory.
		current, err := os.ReadFile(path) //nolint:gosec // See note above.
		if err == nil && bytes.Equal(current, content) {
			return nil
		}
	}

	return atomicfile.Write(path, content, wrapperPerm)
}

// maxSocketPath returns the longest path a Unix socket can be bound at on
// goos: the kernel's sun_path holds 108 bytes on Linux and 104 on macOS and
// the BSDs, and Go, which mutagen is written in, keeps the last for a NUL.
func maxSocketPath(goos string) int {
	if goos == "linux" {
		return 107
	}

	return 103
}

// checkSocketPath refuses a daemon directory, dir, whose daemon could not
// listen on its socket, which mutagen puts in it, because its path would be
// too long.
func checkSocketPath(dir string) error {
	return checkSocketPathOn(runtime.GOOS, dir)
}

func checkSocketPathOn(goos, dir string) error {
	socket := filepath.Join(dir, "daemon", "daemon.sock")

	if limit := maxSocketPath(goos); len(socket) > limit {
		return fmt.Errorf("file sync's mutagen daemon would listen on %s, a path of %d bytes, longer than the %d a "+
			"socket's path can have here; choose a data directory with a shorter path with --data-dir or "+
			"CODEBOX_DATA_DIR", socket, len(socket), limit)
	}

	return nil
}
