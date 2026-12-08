package statesync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// waitDelay is how long git's output is waited for once it is ended.
const waitDelay = 5 * time.Second

// errNoGit reports that git, which shared state is kept with, is not
// installed.
var errNoGit = errors.New("git is not installed; codebox shares state through it")

// gitRunner runs git in a data directory, as codebox does every time: with
// no hooks, no signing and no prompts, as a fixed author, and with none of
// the GIT_ variables that could point it at another repository, index or
// work tree.
type gitRunner struct {
	dir  string
	host string

	// index, if set, is the index file git uses instead of the repository's.
	index string
}

// commandError is a git command that failed.
type commandError struct {
	args   []string
	err    error
	stderr string
}

func (e *commandError) Error() string {
	msg := fmt.Sprintf("git %s: %v", strings.Join(e.args, " "), e.err)
	if e.stderr != "" {
		msg += ": " + e.stderr
	}

	return msg
}

func (e *commandError) Unwrap() error { return e.err }

// keptGitVariables are the GIT_ variables a user's git authentication may
// depend on, and are passed on; every other one is dropped.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var keptGitVariables = []string{"GIT_SSH", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT", "GIT_ASKPASS"}

func (g *gitRunner) env() []string {
	var env []string

	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "GIT_") && !contains(keptGitVariables, name) {
			continue
		}

		if name == "LC_ALL" || name == "LANG" {
			continue
		}

		env = append(env, kv)
	}

	author := "codebox (" + g.host + ")"

	env = append(env,
		"LC_ALL=C",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_LITERAL_PATHSPECS=1",
		"GIT_CONFIG_NOSYSTEM=1",
		// What is checked must be what is sent: a replacement object
		// would have git read one commit, or tree, for another.
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_AUTHOR_NAME="+author, "GIT_AUTHOR_EMAIL=codebox@"+g.host,
		"GIT_COMMITTER_NAME="+author, "GIT_COMMITTER_EMAIL=codebox@"+g.host,
	)

	// ssh may not ask for a passphrase: there is no terminal to ask on.
	if os.Getenv("GIT_SSH_COMMAND") == "" && os.Getenv("GIT_SSH") == "" {
		env = append(env, "GIT_SSH_COMMAND=ssh -o BatchMode=yes")
	}

	if g.index != "" {
		env = append(env, "GIT_INDEX_FILE="+g.index)
	}

	return env
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}

	return false
}

// run runs git with args in the data directory, with stdin, and returns its
// standard output.
func (g *gitRunner) run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	bin, err := exec.LookPath("git")
	if err != nil {
		return nil, errNoGit
	}

	full := append([]string{
		"-C", g.dir,
		"-c", "core.hooksPath=/dev/null",
		"-c", "commit.gpgsign=false",
		"-c", "tag.gpgsign=false",
		"-c", "core.autocrlf=false",
		"-c", "core.fsmonitor=false",
		"-c", "core.symlinks=true",
		"-c", "gc.auto=0",
		"-c", "credential.interactive=never",
	}, args...)

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, bin, full...) //nolint:gosec // G204: git, with arguments codebox builds.
	cmd.Env = g.env()
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// git runs ssh, or a credential helper, which would keep its output
	// open, and the wait for it going, past ctx: the whole group is ended,
	// and its output let go of soon after.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = waitDelay

	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, errors.Join(&commandError{args: args, err: err}, ctx.Err())
		}

		return stdout.Bytes(), &commandError{args: args, err: err, stderr: lastLines(stderr.String(), 5)}
	}

	return stdout.Bytes(), nil
}

// out runs git and returns its output, trimmed.
func (g *gitRunner) out(ctx context.Context, args ...string) (string, error) {
	data, err := g.run(ctx, nil, args...)

	return strings.TrimSpace(string(data)), err
}

// lastLines returns at most n of the last lines of s that are not blank,
// trimmed, on one line.
func lastLines(s string, n int) string {
	var lines []string

	for line := range strings.Lines(s) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}

	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}

	return strings.Join(lines, "; ")
}

// ignore discards an error that cannot change the outcome: a cleanup that is
// best effort, or a lock released on the way out.
func ignore(error) {}

// exitCode returns the exit status of the git command err reports, or -1.
func exitCode(err error) int {
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return exitErr.ExitCode()
	}

	return -1
}
