// Package statesync shares a codebox data directory's state between
// machines through a git repository: the data directory is the work tree,
// and a private repository its origin.
//
// Only the state that is safe to share is: each box's state, the public
// half of its key pair and its pinned host key, and the profiles. A box's
// private key never leaves the machine that created it. Three guards keep it
// out: a .gitignore that ignores all but the shared files, staging the
// shared files by their paths alone, and checking every commit sent or taken
// for anything else.
//
// Every command pulls before it runs, and pushes what it changed after. A
// box -- its files together -- or a profile changed differently on two
// machines is not merged by git: the other machine's version stays, this
// machine's is kept beside it in a conflict record, and the box, or
// profile, is blocked until one is chosen. Other boxes go on syncing.
package statesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/plombardi89/codebox/internal/state"
)

// protocolVersion is the version of how codebox keeps shared state, which
// the marker records. A codebox that predates a version refuses it.
const protocolVersion = 1

var (
	// ErrUnreachable reports that the repository could not be reached: the
	// local copy of the state may be behind, or ahead.
	ErrUnreachable = errors.New("the repository the state is shared through cannot be reached")

	// ErrBusy reports a box that another codebox command on this machine
	// is changing, whose state cannot be synced until it is done.
	ErrBusy = errors.New("another codebox command on this machine is changing a box")

	// ErrInterrupted reports a merge a command was cut short bringing to the
	// work tree, which could not be finished: until it is, a box's files
	// may be some from before it and some from after.
	ErrInterrupted = errors.New("bringing the shared state up to date was cut short, and is not finished")

	// ErrNewerProtocol reports shared state kept by a newer codebox.
	ErrNewerProtocol = errors.New("the shared state is kept by a newer codebox; upgrade codebox")

	// errRejected reports a push the repository refused: it has moved on.
	errRejected = errors.New("the repository has changes this machine does not")
)

// Timeouts of the operations on the repository: a command waits no longer
// for it before going on without it.
const (
	fetchTimeout = 10 * time.Second
	pushTimeout  = 20 * time.Second
	lockTimeout  = 30 * time.Second
)

// marker is the repository's marker file: that the data directory's state
// is shared, and on which branch.
type marker struct {
	Protocol int    `json:"protocol"`
	Branch   string `json:"branch"`
}

// branchName matches the branch names codebox keeps state on.
var branchName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$`)

func parseMarker(data []byte) (marker, error) {
	var m marker
	if err := json.Unmarshal(data, &m); err != nil {
		return m, fmt.Errorf("not codebox's marker: %w", err)
	}

	switch {
	case m.Protocol > protocolVersion:
		return m, fmt.Errorf("%w (protocol %d; this codebox knows %d)", ErrNewerProtocol, m.Protocol, protocolVersion)
	case m.Protocol < 1:
		return m, fmt.Errorf("marker has no protocol version")
	case !branchName.MatchString(m.Branch) || strings.Contains(m.Branch, ".."):
		return m, fmt.Errorf("marker names no usable branch: %q", m.Branch)
	}

	return m, nil
}

// Options are what a Repo needs of the rest of codebox.
type Options struct {
	Log *slog.Logger

	// Host is this machine's name, recorded with what it commits.
	Host string

	// LockBox takes a box's lock without waiting, failing with
	// state.ErrLocked while another command holds it. state.LockBox if nil.
	LockBox func(dataDir, name string) (state.Unlock, error)

	// BoxGone is called for a box another machine deleted, once what this
	// machine has of it is removed, or created afresh under the same name:
	// whatever else of the box that was this machine keeps, its file sync
	// and its ssh_config entry, can go too. ctx bounds it.
	BoxGone func(ctx context.Context, name string)
}

// Repo is a data directory whose state is shared.
type Repo struct {
	dir       string
	branch    string
	host      string
	log       *slog.Logger
	git       *gitRunner
	lockBox   func(dataDir, name string) (state.Unlock, error)
	onBoxGone func(ctx context.Context, name string)

	// validated are the files, by blob and path, already found sound.
	validated map[string]bool
}

func newRepo(dir, branch string, opts Options) *Repo {
	r := &Repo{
		dir: dir, branch: branch, host: opts.Host, log: opts.Log,
		git:       &gitRunner{dir: dir, host: opts.Host},
		lockBox:   opts.LockBox,
		onBoxGone: opts.BoxGone,
		validated: map[string]bool{},
	}

	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}

	if r.host == "" {
		r.host = "unknown"
		if h, err := os.Hostname(); err == nil {
			r.host = h
		}

		r.git.host = r.host
	}

	if r.lockBox == nil {
		r.lockBox = state.LockBox
	}

	if r.onBoxGone == nil {
		r.onBoxGone = func(context.Context, string) {}
	}

	return r
}

// Shared reports whether the state of the data directory dataDir is shared:
// whether it has the marker. It runs no git, and checks nothing else; Open
// does.
func Shared(dataDir string) bool {
	_, err := os.Lstat(filepath.Join(dataDir, markerFile))

	return err == nil
}

// Open returns the shared state of the data directory dataDir, or nil if
// its state is not shared: it has no marker. A marker in a directory that is
// not the root of a git repository with an origin, on the marker's branch,
// is an error, not unshared state.
func Open(ctx context.Context, dataDir string, opts Options) (*Repo, error) {
	data, err := os.ReadFile(filepath.Join(dataDir, markerFile)) //nolint:gosec // G304: the data directory's own file.
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", markerFile, err)
	}

	m, err := parseMarker(data)
	if err != nil {
		return nil, fmt.Errorf("%s in %s: %w", markerFile, dataDir, err)
	}

	dir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}

	r := newRepo(dir, m.Branch, opts)

	if info, err := os.Lstat(filepath.Join(dir, ".git")); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%s says the state is shared, but %s is not a git repository's root", markerFile, dir)
	}

	top, err := r.git.out(ctx, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}

	if !sameDir(top, dir) {
		return nil, fmt.Errorf("%s is inside the git repository %s, not the root of its own", dir, top)
	}

	if _, err := r.git.out(ctx, "remote", "get-url", "origin"); err != nil {
		return nil, fmt.Errorf("the shared state in %s has no origin: %w", dir, err)
	}

	// Either would have git take commits for others' children than they
	// are, and what is checked for something other than what is sent.
	for _, f := range []string{"info/grafts", "shallow"} {
		if _, err := os.Lstat(filepath.Join(dir, ".git", f)); err == nil {
			return nil, fmt.Errorf("%w: the shared state in %s has .git/%s, which codebox does not support",
				ErrIntegrity, dir, f)
		}
	}

	if head, err := r.git.out(ctx, "symbolic-ref", "-q", "HEAD"); err != nil || head != "refs/heads/"+m.Branch {
		return nil, fmt.Errorf("the shared state in %s is not on its branch, %s; check it out with "+
			"'git -C %s checkout %s'", dir, m.Branch, dir, m.Branch)
	}

	return r, nil
}

func sameDir(a, b string) bool {
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)

	return errA == nil && errB == nil && ra == rb
}

// Dir returns the data directory.
func (r *Repo) Dir() string { return r.dir }

// lock takes the lock that keeps commands on this machine from working on
// the repository at once. It is taken before any box's lock, never after.
func (r *Repo) lock(ctx context.Context) (state.Unlock, error) {
	ctx, cancel := context.WithTimeout(ctx, lockTimeout)
	defer cancel()

	unlock, err := state.LockSync(ctx, r.dir)
	if errors.Is(err, state.ErrLocked) {
		return nil, fmt.Errorf("%w: %w", ErrBusy, err)
	}

	return unlock, err
}

// head returns the commit the branch is at, or "" before the first.
func (r *Repo) head(ctx context.Context) (string, error) {
	out, err := r.git.out(ctx, "rev-parse", "-q", "--verify", "refs/heads/"+r.branch)
	if err != nil && exitCode(err) == 1 {
		return "", nil
	}

	return out, err
}

// remoteTip returns the commit origin's branch was last fetched at, or "".
func (r *Repo) remoteTip(ctx context.Context) (string, error) {
	out, err := r.git.out(ctx, "rev-parse", "-q", "--verify", "refs/remotes/origin/"+r.branch)
	if err != nil && exitCode(err) == 1 {
		return "", nil
	}

	return out, err
}

// fetch fetches origin's branch, within fetchTimeout. A repository that
// cannot be reached is an ErrUnreachable; one that has no branch is not: the
// shared state was removed from it, which --offline does not get past.
func (r *Repo) fetch(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	_, err := r.git.run(ctx, nil, "fetch", "--quiet", "--no-tags", "origin",
		"+refs/heads/"+r.branch+":refs/remotes/origin/"+r.branch)

	switch ce, ok := errors.AsType[*commandError](err); {
	case err == nil:
		return nil
	case ok && strings.Contains(ce.stderr, "couldn't find remote ref"):
		return fmt.Errorf("the repository has no branch %s: the shared state was removed from it: %w", r.branch, err)
	default:
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
}

// isAncestor reports whether commit a is an ancestor of b, or b itself.
func (r *Repo) isAncestor(ctx context.Context, a, b string) (bool, error) {
	_, err := r.git.run(ctx, nil, "merge-base", "--is-ancestor", a, b)

	switch {
	case err == nil:
		return true, nil
	case exitCode(err) == 1:
		return false, nil
	default:
		return false, err
	}
}

// Pull brings this machine's state up to date with the repository's:
// whatever an interrupted command left is committed first, and what the
// repository has merged in. A box or profile changed differently on both is
// blocked, with both versions kept. What this machine has that the
// repository does not is checked, before anything is fetched, and sent. A
// repository that cannot be reached is an ErrUnreachable; the local state is
// then as it was.
func (r *Repo) Pull(ctx context.Context) error {
	unlock, err := r.lock(ctx)
	if err != nil {
		return err
	}

	defer func() { ignore(unlock()) }()

	if err := r.recover(ctx); err != nil {
		return err
	}

	if err := r.commit(ctx, "changes an interrupted command left on "+r.host); err != nil {
		return err
	}

	if err := r.checkOutgoing(ctx); err != nil {
		return err
	}

	// A repository that moves on between the fetch and the push is fetched
	// again, once: the state is up to date only when this machine's is the
	// repository's.
	for attempt := 1; ; attempt++ {
		if err := r.fetch(ctx); err != nil {
			return err
		}

		if err := r.mergeRemote(ctx); err != nil {
			return err
		}

		err := r.pushOnce(ctx)

		switch {
		case errors.Is(err, errRejected) && attempt < 2:
			continue
		case errors.Is(err, errRejected):
			return fmt.Errorf("%w: the repository keeps changing", ErrBusy)
		case errors.Is(err, ErrIntegrity):
			return err
		case err != nil:
			r.log.Warn("could not send this machine's state; the next command sends it", "error", err)
		}

		return nil
	}
}

// checkOutgoing checks every commit this machine has that the repository
// did not, when it was last fetched: none is to be acted on, nor sent, if it
// is not sound.
func (r *Repo) checkOutgoing(ctx context.Context) error {
	head, err := r.head(ctx)
	if err != nil || head == "" {
		return err
	}

	tip, err := r.remoteTip(ctx)
	if err != nil {
		return err
	}

	return r.validateRange(ctx, tip, head)
}

// Commit commits what a command changed, with message, without sending it:
// for when the repository cannot be reached. The next command sends it.
func (r *Repo) Commit(ctx context.Context, message string) error {
	unlock, err := r.lock(ctx)
	if err != nil {
		return err
	}

	defer func() { ignore(unlock()) }()

	if err := r.recover(ctx); err != nil {
		return err
	}

	return r.commit(ctx, message)
}

// Push commits what a command changed, with message, and sends it to the
// repository. A repository that has moved on is fetched and merged first,
// once. What cannot be sent -- the repository unreachable, or a box another
// command is changing -- stays committed here, for the next command to send,
// and the error says so.
func (r *Repo) Push(ctx context.Context, message string) error {
	unlock, err := r.lock(ctx)
	if err != nil {
		return err
	}

	defer func() { ignore(unlock()) }()

	if err := r.recover(ctx); err != nil {
		return err
	}

	if err := r.commit(ctx, message); err != nil {
		return err
	}

	err = r.pushOnce(ctx)
	if !errors.Is(err, errRejected) {
		return err
	}

	if err := r.fetch(ctx); err != nil {
		return err
	}

	if err := r.mergeRemote(ctx); err != nil {
		return err
	}

	return r.pushOnce(ctx)
}

// mergeRemote merges what was fetched of origin's branch, every commit of
// it checked first, and brings the work tree to the result.
func (r *Repo) mergeRemote(ctx context.Context) error {
	ours, err := r.head(ctx)
	if err != nil {
		return err
	}

	theirs, err := r.remoteTip(ctx)
	if err != nil || theirs == "" {
		return errors.Join(err, fmt.Errorf("origin has no branch %s", r.branch))
	}

	if err := r.validateRange(ctx, ours, theirs); err != nil {
		return err
	}

	target, blocked, err := r.integrate(ctx, ours, theirs)
	if err != nil {
		return err
	}

	for _, u := range blocked {
		r.log.Warn("changed differently on another machine; blocked until one version is chosen with "+
			"'codebox state resolve'", "what", u.String())
	}

	return r.apply(ctx, target, false)
}

// pushOnce sends what this machine has that origin's branch, as last
// fetched, does not: every commit of it checked first. errRejected reports
// a repository that has moved on.
func (r *Repo) pushOnce(ctx context.Context) error {
	head, err := r.head(ctx)
	if err != nil || head == "" {
		return err
	}

	tip, err := r.remoteTip(ctx)
	if err != nil {
		return err
	}

	if tip == head {
		return nil
	}

	if tip != "" {
		if ahead, err := r.isAncestor(ctx, head, tip); err != nil || ahead {
			return err
		}
	}

	if err := r.validateRange(ctx, tip, head); err != nil {
		return err
	}

	return r.pushCommit(ctx, head)
}

// pushCommit pushes commit to origin's branch, within pushTimeout, with
// extra arguments to git push. errRejected reports a repository that has
// moved on, or that a lease in extra does not hold for; one that refuses
// the push for anything else is not an ErrUnreachable.
func (r *Repo) pushCommit(ctx context.Context, commit string, extra ...string) error {
	pctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()

	args := append([]string{"push", "--porcelain", "--no-verify"}, extra...)

	out, err := r.git.run(pctx, nil, append(args, "origin", commit+":refs/heads/"+r.branch)...)
	if err == nil {
		// The remote branch is now where this machine's is.
		_, err = r.git.run(ctx, nil, "update-ref", "refs/remotes/origin/"+r.branch, commit)

		return err
	}

	// A ref git did not update is reported as "!", its flag, a tab, the
	// refspec, a tab, and why.
	for line := range strings.Lines(string(out)) {
		flag, rest, _ := strings.Cut(line, "\t")
		if flag != "!" {
			continue
		}

		_, why, _ := strings.Cut(rest, "\t")
		why = strings.TrimSpace(why)

		if strings.HasPrefix(why, "[rejected]") {
			return fmt.Errorf("%w: %s", errRejected, why)
		}

		return fmt.Errorf("the repository refused this machine's state: %s: %w", why, err)
	}

	return fmt.Errorf("%w: %w", ErrUnreachable, err)
}
