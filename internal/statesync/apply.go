package statesync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

// journalFile records a merge being brought to the work tree, so that one
// cut short is finished before anything else is done: otherwise a box's new
// state and old public key, say, could be committed as an edit.
const journalFile = "codebox-apply.json"

type journal struct {
	Target string `json:"target"`
}

func (r *Repo) journalPath() string { return filepath.Join(r.dir, ".git", journalFile) }

// recover finishes bringing the work tree to a merge an earlier command was
// cut short bringing it to. One that cannot be finished is an ErrInterrupted.
func (r *Repo) recover(ctx context.Context) error {
	data, err := os.ReadFile(r.journalPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("%w: %w", ErrInterrupted, err)
	}

	var j journal
	if err := json.Unmarshal(data, &j); err != nil || j.Target == "" {
		return fmt.Errorf("%w: reading %s: %w", ErrInterrupted, r.journalPath(),
			errors.Join(err, errors.New("no target")))
	}

	r.log.Warn("finishing bringing the shared state up to date, which a command was cut short doing")

	if err := r.apply(ctx, j.Target, true); err != nil {
		return fmt.Errorf("%w: %w", ErrInterrupted, err)
	}

	return nil
}

func isShared(p string) bool {
	_, ok := unitOf(p)

	return ok
}

// localUnits returns the units with files in the work tree, or in t, the
// branch's tree, whose files may have been deleted since.
func (r *Repo) localUnits(t tree) ([]unit, error) {
	set := map[unit]bool{}

	for u := range t.units() {
		set[u] = true
	}

	for _, p := range []string{markerFile, ignoreFile} {
		if _, err := os.Lstat(filepath.Join(r.dir, p)); err == nil {
			set[unit{kind: kindMeta, name: p}] = true
		}
	}

	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, err
	}

	for _, e := range entries {
		name := e.Name()

		switch {
		case name == conflictDir || name == "profiles":
			files, err := os.ReadDir(filepath.Join(r.dir, name))
			if err != nil {
				return nil, err
			}

			for _, f := range files {
				if u, ok := unitOf(name + "/" + f.Name()); ok {
					set[u] = true
				}
			}
		case e.IsDir() && boxname.Validate(name) == nil:
			set[unit{kind: kindBox, name: name}] = true
		}
	}

	return slices.SortedFunc(maps.Keys(set), compareUnits), nil
}

func compareUnits(a, b unit) int { return strings.Compare(a.String(), b.String()) }

// unitPaths returns the paths of the unit's files that are in the work tree,
// or in t, the branch's tree: those to stage, deletions included.
func (r *Repo) unitPaths(u unit, t tree) []string {
	var paths []string

	for _, p := range append(u.livePaths(), u.conflictPath()) {
		_, tracked := t[p]
		if _, err := os.Lstat(filepath.Join(r.dir, p)); err == nil || tracked {
			paths = append(paths, p)
		}
	}

	return paths
}

// lockUnits takes the lock of every box among units, without waiting: one
// another command holds is an ErrBusy. The returned function releases them.
func (r *Repo) lockUnits(units []unit) (func(), error) {
	var unlocks []state.Unlock

	release := func() {
		for _, u := range unlocks {
			ignore(u())
		}
	}

	for _, u := range units {
		if u.kind != kindBox {
			continue
		}

		unlock, err := r.lockBox(r.dir, u.name)
		if err != nil {
			release()

			if errors.Is(err, state.ErrLocked) {
				return nil, fmt.Errorf("%w: %s", ErrBusy, u.name)
			}

			return nil, err
		}

		unlocks = append(unlocks, unlock)
	}

	return release, nil
}

// stage writes a tree of the branch's tree, with the files of units as they
// are in the work tree, and extra, by path, through an index of its own, and
// returns its ID. The repository's index is not used: what an interrupted
// command left staged there is never committed.
func (r *Repo) stage(ctx context.Context, head string, t tree, units []unit, extra map[string][]byte) (string, error) {
	index := filepath.Join(r.dir, ".git", "codebox-stage-index")
	defer func() { ignore(os.Remove(index)) }()

	g := *r.git
	g.index = index

	base := []string{"read-tree", "--empty"}
	if head != "" {
		base = []string{"read-tree", head}
	}

	if _, err := g.run(ctx, nil, base...); err != nil {
		return "", err
	}

	var paths []string
	for _, u := range units {
		paths = append(paths, r.unitPaths(u, t)...)
	}

	if len(paths) > 0 {
		if _, err := g.run(ctx, nil, append([]string{"add", "-A", "-f", "--"}, paths...)...); err != nil {
			return "", err
		}
	}

	for _, p := range slices.Sorted(maps.Keys(extra)) {
		oid, err := r.hashObject(ctx, extra[p])
		if err != nil {
			return "", err
		}

		if _, err := g.run(ctx, nil, "update-index", "--add", "--cacheinfo", "100644,"+oid+","+p); err != nil {
			return "", err
		}
	}

	return g.out(ctx, "write-tree")
}

// commit commits what has changed of the shared files, with message. A box
// another command is changing is left out, for that command to commit; the
// files of every other one are listed and staged under its lock, so that
// none is committed half written. The tree is checked before it is
// committed, and what is committed is that tree.
func (r *Repo) commit(ctx context.Context, message string) error {
	head, err := r.head(ctx)
	if err != nil {
		return err
	}

	t, err := r.readTree(ctx, head)
	if err != nil {
		return err
	}

	all, err := r.localUnits(t)
	if err != nil {
		return err
	}

	var units []unit

	release, err := r.lockAvailable(all, &units)
	if err != nil {
		return err
	}

	defer release()

	treeOID, err := r.stage(ctx, head, t, units, nil)
	if err != nil {
		return err
	}

	_, err = r.commitTree(ctx, head, treeOID, message)

	return err
}

// lockAvailable takes the lock of every box among units that no other
// command holds, and adds those units, and every unit that is not a box, to
// available. The returned function releases the locks.
func (r *Repo) lockAvailable(units []unit, available *[]unit) (func(), error) {
	var unlocks []state.Unlock

	release := func() {
		for _, u := range unlocks {
			ignore(u())
		}
	}

	for _, u := range units {
		if u.kind == kindBox {
			unlock, err := r.lockBox(r.dir, u.name)
			if errors.Is(err, state.ErrLocked) {
				r.log.Debug("not committing a box another command is changing", "box", u.name)

				continue
			}

			if err != nil {
				release()

				return nil, err
			}

			unlocks = append(unlocks, unlock)
		}

		*available = append(*available, u)
	}

	return release, nil
}

// commitTree commits treeOID on head with message, if it differs from
// head's tree, checking it first, and moves the branch and the index to the
// commit. It returns the commit, or head if there was nothing to commit.
func (r *Repo) commitTree(ctx context.Context, head, treeOID, message string) (string, error) {
	if head != "" {
		headTree, err := r.git.out(ctx, "rev-parse", head+"^{tree}")
		if err != nil {
			return "", err
		}

		if headTree == treeOID {
			return head, nil
		}
	}

	t, err := r.readTree(ctx, treeOID)
	if err != nil {
		return "", err
	}

	if err := r.validateTree(ctx, "the files to commit", t); err != nil {
		return "", err
	}

	args := []string{"commit-tree", treeOID, "-m", message}
	if head != "" {
		args = append(args, "-p", head)
	}

	commit, err := r.git.out(ctx, args...)
	if err != nil {
		return "", err
	}

	if err := r.moveBranch(ctx, head, commit); err != nil {
		return "", err
	}

	return commit, nil
}

// moveBranch moves the branch from old to commit, if it is still at old, and
// the index with it.
func (r *Repo) moveBranch(ctx context.Context, old, commit string) error {
	if old == "" {
		old = strings.Repeat("0", len(commit))
	}

	if _, err := r.git.run(ctx, nil, "update-ref", "refs/heads/"+r.branch, commit, old); err != nil {
		return err
	}

	_, err := r.git.run(ctx, nil, "read-tree", commit)

	return err
}

// apply brings the work tree, index and branch to target. Every unit that
// differs is written whole, each file atomically, under its box's lock, with
// a journal so that one cut short is finished by the next command; the
// repository's own files are written last, the marker that turns sharing on
// the very last. A unit whose files in the work tree are neither as the
// branch has them nor as target does, changed here since they were
// committed, is an ErrBusy -- unless recovering, when the work tree's
// version is set aside instead, as a conflict, and the unit blocked: an
// apply cut short let go of the unit's lock, and a command may have changed
// it since. A box target has no file of is removed, its private key with it.
func (r *Repo) apply(ctx context.Context, target string, recovering bool) error {
	head, err := r.head(ctx)
	if err != nil {
		return err
	}

	// The branch was moved, and the index may not have been, by an apply
	// cut short between the two.
	if head == target {
		if _, err := r.git.run(ctx, nil, "read-tree", target); err != nil {
			return err
		}

		return r.clearJournal()
	}

	from, err := r.readTree(ctx, head)
	if err != nil {
		return err
	}

	to, err := r.readTree(ctx, target)
	if err != nil {
		return err
	}

	if err := r.validateTree(ctx, target, to); err != nil {
		return err
	}

	fromUnits, toUnits := from.units(), to.units()

	var changed []unit

	for u := range unionUnits(fromUnits, toUnits) {
		if !fromUnits[u].equal(toUnits[u]) {
			changed = append(changed, u)
		}
	}

	slices.SortFunc(changed, applyOrder)

	release, err := r.lockUnits(changed)
	if err != nil {
		return err
	}

	defer release()

	blobs, err := r.blobsOf(ctx, from, to, changed)
	if err != nil {
		return err
	}

	var setAside []unit

	for _, u := range changed {
		matches, err := r.workTreeMatches(u, fromUnits[u], toUnits[u], blobs)

		switch {
		case err != nil:
			return err
		case matches:
		case !recovering:
			return fmt.Errorf("%w: %s has changed here since it was last committed", ErrBusy, u)
		case u.kind == kindMeta:
			return fmt.Errorf("%w: %s was changed here while the state was being brought up to date",
				ErrIntegrity, u.name)
		default:
			setAside = append(setAside, u)
		}
	}

	if len(setAside) > 0 {
		if target, err = r.setAside(ctx, target, to, setAside); err != nil {
			return err
		}

		if to, err = r.readTree(ctx, target); err != nil {
			return err
		}

		toUnits = to.units()

		if blobs, err = r.blobsOf(ctx, from, to, changed); err != nil {
			return err
		}
	}

	if err := r.writeJournal(target); err != nil {
		return err
	}

	for _, u := range changed {
		if err := r.writeUnit(ctx, u, fromUnits[u], toUnits[u], blobs); err != nil {
			return err
		}
	}

	if err := r.moveBranch(ctx, head, target); err != nil {
		return err
	}

	return r.clearJournal()
}

// applyOrder orders units as apply writes them: boxes and profiles first,
// then the repository's own files, its marker last.
func applyOrder(a, b unit) int {
	rank := func(u unit) int {
		switch {
		case u.kind != kindMeta:
			return 0
		case u.name != markerFile:
			return 1
		default:
			return 2
		}
	}

	if ra, rb := rank(a), rank(b); ra != rb {
		return ra - rb
	}

	return compareUnits(a, b)
}

// setAside returns a commit on target in which each of units, changed here
// by a command while an apply cut short had let go of it, is blocked: target's
// version stays, and the work tree's is set aside in its conflict record.
// Nothing either had is lost.
func (r *Repo) setAside(ctx context.Context, target string, to tree, units []unit) (string, error) {
	merged := tree{}
	maps.Copy(merged, to)

	toUnits := to.units()

	for _, u := range units {
		here := snapshot{}
		sum := sha256.New()

		for _, p := range append(u.livePaths(), u.conflictPath()) {
			data, err := os.ReadFile(filepath.Join(r.dir, p)) //nolint:gosec // G304: a shared file's path.
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}

			if err != nil {
				return "", err
			}

			oid, err := r.hashObject(ctx, data)
			if err != nil {
				return "", err
			}

			here[p] = entry{mode: "100644", oid: oid}
			sum.Write([]byte(p + " " + oid + "\n"))
		}

		result, err := r.conflict(ctx, u, here, toUnits[u], hex.EncodeToString(sum.Sum(nil))[:12])
		if err != nil {
			return "", err
		}

		for p := range toUnits[u] {
			delete(merged, p)
		}

		maps.Copy(merged, result)

		r.log.Warn("changed here while the shared state was being brought up to date; this machine's version is "+
			"set aside, and blocked until one is chosen with 'codebox state resolve'", "what", u.String())
	}

	treeOID, err := r.writeTree(ctx, merged)
	if err != nil {
		return "", err
	}

	return r.git.out(ctx, "commit-tree", treeOID, "-p", target, "-m",
		"Set aside what changed on "+r.host+" while the state was being brought up to date")
}

func unionUnits(a, b map[unit]snapshot) map[unit]bool {
	all := map[unit]bool{}
	for u := range a {
		all[u] = true
	}

	for u := range b {
		all[u] = true
	}

	return all
}

// blobsOf returns the contents of the files of the units in either tree.
func (r *Repo) blobsOf(ctx context.Context, from, to tree, units []unit) (map[string][]byte, error) {
	var oids []string

	for _, t := range []tree{from, to} {
		us := t.units()
		for _, u := range units {
			for _, e := range us[u] {
				oids = append(oids, e.oid)
			}
		}
	}

	return r.readBlobs(ctx, oids)
}

// workTreeMatches reports whether each of the unit's files in the work tree
// is as from or to has it: none changed, added or removed since, but by
// this apply, or one before it that was cut short.
func (r *Repo) workTreeMatches(u unit, from, to snapshot, blobs map[string][]byte) (bool, error) {
	for _, p := range append(u.livePaths(), u.conflictPath()) {
		if err := refuseLinks(r.dir, p); err != nil {
			return false, err
		}

		data, err := os.ReadFile(filepath.Join(r.dir, p)) //nolint:gosec // G304: a shared file's path.
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}

		present := err == nil
		is := func(s snapshot) bool {
			e, tracked := s[p]

			return tracked == present && (!tracked || bytes.Equal(data, blobs[e.oid]))
		}

		if !is(from) && !is(to) {
			return false, nil
		}
	}

	return true, nil
}

// writeUnit brings the unit's files in the work tree from from to to.
func (r *Repo) writeUnit(ctx context.Context, u unit, from, to snapshot, blobs map[string][]byte) error {
	if u.kind == kindBox && len(to) == 0 {
		r.log.Info("removing a box another machine deleted", "box", u.name)

		if err := r.removeFiles(from); err != nil {
			return err
		}

		return r.removeBox(ctx, u.name)
	}

	for _, p := range slices.Sorted(maps.Keys(unionSnap(from, to))) {
		full := filepath.Join(r.dir, p)

		e, keep := to[p]
		if !keep {
			if err := os.Remove(full); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}

			continue
		}

		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return err
		}

		if err := atomicfile.Write(full, blobs[e.oid], filePerm(p)); err != nil {
			return fmt.Errorf("writing %s: %w", p, err)
		}
	}

	if u.kind == kindBox {
		return r.checkReplaced(ctx, u, from, to, blobs)
	}

	return nil
}

// removeFiles removes a unit's files as from has them, its conflict record
// included, which is outside a box's directory.
func (r *Repo) removeFiles(from snapshot) error {
	for p := range from {
		if err := os.Remove(filepath.Join(r.dir, p)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}

	return nil
}

// checkReplaced retires what this machine keeps of a box another machine
// deleted and created afresh, under the same name, since the last time this
// one brought its state up to date: the box's public key changed. Its file
// sync and its ssh_config entry are for the box that was, and so is its
// private key, if this machine has one that does not pair with the new
// public key -- unless the box is blocked, when it may pair with a version
// set aside.
func (r *Repo) checkReplaced(ctx context.Context, u unit, from, to snapshot, blobs map[string][]byte) error {
	pubPath := u.name + "/" + publicKeyFile

	was, hadKey := from[pubPath]
	now, hasKey := to[pubPath]

	if !hadKey || !hasKey || was.oid == now.oid {
		return nil
	}

	r.log.Info("the box was created afresh on another machine; retiring what this machine had of the box that was",
		"box", u.name)

	r.boxGone(ctx, u.name)

	if _, blocked := to[u.conflictPath()]; blocked {
		return nil
	}

	privPath := filepath.Join(r.dir, u.name, "ssh", "id_ed25519")

	priv, err := os.ReadFile(privPath) //nolint:gosec // G304: a box's own key.
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	if pairs(priv, blobs[now.oid]) {
		return nil
	}

	return os.Remove(privPath)
}

// pairs reports whether the private key priv pairs with the public key pub.
func pairs(priv, pub []byte) bool {
	derived, err := sshkey.DerivePublicKey(priv)
	if err != nil {
		return false
	}

	a, _, _, _, errA := ssh.ParseAuthorizedKey(derived)
	b, _, _, _, errB := ssh.ParseAuthorizedKey(pub)

	return errA == nil && errB == nil && bytes.Equal(a.Marshal(), b.Marshal())
}

// boxFilesHere are the files codebox keeps in a box's directory, which
// removing the box removes: what is shared, and its private key.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var boxFilesHere = []string{stateFile, publicKeyFile, knownHostsFile, "ssh/id_ed25519"}

// removeBox removes what codebox keeps of the box name, deleted on another
// machine: its files, its private key too, and their directories, if that
// leaves them empty. Anything else in them is someone else's, and stays,
// with the directory. The caller holds the box's lock.
func (r *Repo) removeBox(ctx context.Context, name string) error {
	if err := refuseLinks(r.dir, name+"/ssh/x"); err != nil {
		return err
	}

	for _, f := range boxFilesHere {
		p := filepath.Join(r.dir, name, filepath.FromSlash(f))

		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}

		// A write cut short leaves its temporary file.
		temps, err := filepath.Glob(filepath.Join(filepath.Dir(p), "."+filepath.Base(p)+".tmp-*"))
		if err != nil {
			return err
		}

		for _, t := range temps {
			if err := os.Remove(t); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}

	for _, d := range []string{filepath.Join(r.dir, name, "ssh"), filepath.Join(r.dir, name)} {
		if err := os.Remove(d); err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.log.Warn("left a deleted box's directory, which holds files codebox did not make", "dir", d)

			break
		}
	}

	r.boxGone(ctx, name)

	return nil
}

// boxGone tells the rest of codebox a box is gone, within a time of its own:
// the caller holds locks.
func (r *Repo) boxGone(ctx context.Context, name string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), boxGoneTimeout)
	defer cancel()

	r.onBoxGone(ctx, name)
}

// boxGoneTimeout bounds what is done for a box another machine deleted or
// replaced.
const boxGoneTimeout = 30 * time.Second

func unionSnap(a, b snapshot) snapshot {
	out := snapshot{}
	maps.Copy(out, a)
	maps.Copy(out, b)

	return out
}

// refuseLinks refuses a path in the data directory dir that is, or is under,
// a symbolic link: a file written there would be written wherever it
// points.
func refuseLinks(dir, p string) error {
	cur := dir

	for _, part := range strings.Split(p, "/") {
		cur = filepath.Join(cur, part)

		info, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}

		if err != nil {
			return err
		}

		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s is a symbolic link", ErrIntegrity, cur)
		}
	}

	return nil
}

func (r *Repo) writeJournal(target string) error {
	data, err := json.Marshal(journal{Target: target})
	if err != nil {
		return err
	}

	return atomicfile.Write(r.journalPath(), data, 0o600)
}

func (r *Repo) clearJournal() error {
	if err := os.Remove(r.journalPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	return nil
}
