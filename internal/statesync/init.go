package statesync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/sshkey"
)

// defaultBranch is the branch codebox keeps state on in a repository it
// publishes to.
const defaultBranch = "main"

// initSentinel, in .git, marks a repository Init made and has not finished:
// one cut short, which the next Init starts over.
const initSentinel = "codebox-init"

// ErrNotEmpty reports a data directory that cannot join shared state,
// because it has boxes of its own.
var ErrNotEmpty = errors.New("the data directory has boxes of its own")

// Joined says what Init did.
type Joined struct {
	// Published is set when the data directory's state was published to
	// an empty repository; otherwise it joined the repository's.
	Published bool

	// Boxes are the boxes shared: published, or joined.
	Boxes []string
}

// Init shares the state of the data directory dataDir through the git
// repository url. An empty repository is published to, with the data
// directory's boxes and profiles. One with codebox's state is joined, by a
// data directory with no box of its own: what is there is taken. A data
// directory that cannot join, a repository with anything else, or one that
// is published to meanwhile, is refused, and nothing is left shared. The
// marker that turns sharing on is written last: an Init cut short leaves
// the state unshared, and the next one starts over.
func Init(ctx context.Context, dataDir, url string, opts Options) (*Joined, error) {
	dir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}

	r := newRepo(dir, defaultBranch, opts)

	// Everything is checked under the lock, so that two Inits do not both
	// find the data directory unshared, nor a command syncing meanwhile see
	// half of it shared.
	unlock, err := r.lock(ctx)
	if err != nil {
		return nil, err
	}

	defer func() { ignore(unlock()) }()

	if err := r.checkUnshared(); err != nil {
		return nil, err
	}

	refs, err := r.remoteRefs(ctx, url)
	if err != nil {
		return nil, err
	}

	if len(refs) == 0 {
		return r.publish(ctx, url)
	}

	if !slices.Contains(refs, "refs/heads/"+r.branch) {
		return nil, fmt.Errorf("%s has no branch %s: it is not codebox's shared state", url, r.branch)
	}

	return r.join(ctx, url)
}

// checkUnshared checks the data directory has nothing Init would write: no
// marker, repository or .gitignore. A repository an Init cut short made is
// removed, for this one to start over.
func (r *Repo) checkUnshared() error {
	if _, err := os.Lstat(filepath.Join(r.dir, markerFile)); err == nil {
		return fmt.Errorf("the state of %s is shared already", r.dir)
	}

	gitDir := filepath.Join(r.dir, ".git")

	if info, err := os.Lstat(gitDir); err == nil {
		if _, err := os.Lstat(filepath.Join(gitDir, initSentinel)); err != nil || !info.IsDir() {
			return fmt.Errorf("%s is a git repository already; codebox shares state only from a data "+
				"directory of its own", r.dir)
		}

		r.log.Warn("starting over sharing the state, which an earlier 'codebox state init' was cut short doing")

		if err := os.RemoveAll(gitDir); err != nil {
			return err
		}
	}

	if _, err := os.Lstat(filepath.Join(r.dir, ignoreFile)); err == nil {
		return fmt.Errorf("%s has a %s of its own, which sharing its state would replace; move it aside",
			r.dir, ignoreFile)
	}

	return nil
}

// remoteRefs returns the refs the repository url has, within fetchTimeout.
func (r *Repo) remoteRefs(ctx context.Context, url string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	out, err := r.git.run(ctx, nil, "ls-remote", url)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}

	var refs []string

	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if _, ref, ok := strings.Cut(sc.Text(), "\t"); ok {
			refs = append(refs, ref)
		}
	}

	return refs, sc.Err()
}

// localBoxes returns the directories of dir that hold anything of a box: its
// state, either half of its key pair, or its pinned host key.
func localBoxes(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	var boxes []string

	for _, e := range entries {
		if !e.IsDir() || boxname.Validate(e.Name()) != nil {
			continue
		}

		for _, f := range boxFilesHere {
			if _, err := os.Lstat(filepath.Join(dir, e.Name(), f)); err == nil {
				boxes = append(boxes, e.Name())

				break
			}
		}
	}

	return boxes, nil
}

// initRepo makes the data directory a git repository on the branch, with
// url as its origin, marked as one Init has not finished.
func (r *Repo) initRepo(ctx context.Context, url string) error {
	if _, err := r.git.run(ctx, nil, "init", "-q", "-b", r.branch); err != nil {
		return err
	}

	if err := atomicfile.Write(filepath.Join(r.dir, ".git", initSentinel), nil, 0o600); err != nil {
		return err
	}

	_, err := r.git.run(ctx, nil, "remote", "add", "origin", url)

	return err
}

// finishInit marks the repository as one Init finished.
func (r *Repo) finishInit() error {
	return os.Remove(filepath.Join(r.dir, ".git", initSentinel))
}

// undo removes what Init made: the repository, and the files it wrote, by
// their paths.
func (r *Repo) undo(written []string) {
	ignore(os.RemoveAll(filepath.Join(r.dir, ".git")))

	for _, p := range written {
		ignore(os.Remove(filepath.Join(r.dir, p)))
	}
}

func markerContents(branch string) ([]byte, error) {
	m, err := json.Marshal(marker{Protocol: protocolVersion, Branch: branch})

	return append(m, '\n'), err
}

// publish shares the data directory's state through the empty repository
// url, with its boxes and profiles.
func (r *Repo) publish(ctx context.Context, url string) (_ *Joined, err error) {
	var written []string

	defer func() {
		if err != nil {
			r.undo(written)
		}
	}()

	boxes, err := localBoxes(r.dir)
	if err != nil {
		return nil, err
	}

	units := make([]unit, len(boxes))
	for i, box := range boxes {
		units[i] = unit{kind: kindBox, name: box}
	}

	// A box another command is changing would be left out.
	release, err := r.lockUnits(units)
	if err != nil {
		return nil, err
	}

	defer release()

	if err := r.repairPublicKeys(boxes); err != nil {
		return nil, err
	}

	if err := r.initRepo(ctx, url); err != nil {
		return nil, err
	}

	all, err := r.localUnits(tree{})
	if err != nil {
		return nil, err
	}

	m, err := markerContents(r.branch)
	if err != nil {
		return nil, err
	}

	meta := map[string][]byte{markerFile: m, ignoreFile: []byte(ignoreContents)}

	treeOID, err := r.stage(ctx, "", tree{}, all, meta)
	if err != nil {
		return nil, err
	}

	commit, err := r.commitTree(ctx, "", treeOID, "Publish codebox's state from "+r.host)
	if err != nil {
		return nil, err
	}

	// Only while the repository has no branch: one another machine
	// published to meanwhile is joined, not overwritten.
	if err := r.pushCommit(ctx, commit, "--force-with-lease=refs/heads/"+r.branch+":"); err != nil {
		if errors.Is(err, errRejected) {
			return nil, fmt.Errorf("%s is no longer empty: another machine published to it; run 'codebox "+
				"state init' again to join it, from a data directory with no boxes", url)
		}

		return nil, err
	}

	for _, p := range []string{ignoreFile, markerFile} {
		written = append(written, p)

		if err := atomicfile.Write(filepath.Join(r.dir, p), meta[p], filePerm(p)); err != nil {
			return nil, err
		}
	}

	if err := r.finishInit(); err != nil {
		return nil, err
	}

	return &Joined{Published: true, Boxes: boxes}, nil
}

// repairPublicKeys derives the public key of each of boxes whose public key
// file is gone from its private key: the other machines need it. None is
// written through a link.
func (r *Repo) repairPublicKeys(boxes []string) error {
	for _, box := range boxes {
		for _, f := range boxFilesHere {
			if err := refuseLinks(r.dir, box+"/"+f); err != nil {
				return err
			}
		}

		sshDir := filepath.Join(r.dir, box, "ssh")
		if _, err := os.Stat(sshkey.PrivateKeyPath(sshDir)); err != nil {
			continue
		}

		if _, err := os.Stat(sshkey.PublicKeyPath(sshDir)); errors.Is(err, fs.ErrNotExist) {
			if err := sshkey.Generate(sshDir, r.log); err != nil {
				return err
			}
		}
	}

	return nil
}

// join takes the shared state of the repository url, into a data directory
// with no box of its own. Its profiles are kept, and shared, unless the
// repository has a different profile of the same name.
func (r *Repo) join(ctx context.Context, url string) (_ *Joined, err error) {
	var written []string

	defer func() {
		if err != nil {
			r.undo(written)
		}
	}()

	if err := r.initRepo(ctx, url); err != nil {
		return nil, err
	}

	if err := r.fetch(ctx); err != nil {
		return nil, err
	}

	tip, err := r.remoteTip(ctx)
	if err != nil || tip == "" {
		return nil, errors.Join(err, fmt.Errorf("%s has no branch %s", url, r.branch))
	}

	if err := r.validateRange(ctx, "", tip); err != nil {
		return nil, err
	}

	t, err := r.readTree(ctx, tip)
	if err != nil {
		return nil, err
	}

	if err := r.checkNoBoxes(ctx, t); err != nil {
		return nil, err
	}

	if err := r.checkProfiles(ctx, t); err != nil {
		return nil, err
	}

	for p := range t {
		if _, err := os.Lstat(filepath.Join(r.dir, p)); errors.Is(err, fs.ErrNotExist) {
			written = append(written, p)
		}
	}

	if err := r.apply(ctx, tip, false); err != nil {
		return nil, err
	}

	if err := r.commit(ctx, "Profiles from "+r.host); err != nil {
		return nil, err
	}

	if err := r.pushOnce(ctx); err != nil {
		r.log.Warn("could not share this machine's profiles; the next command shares them", "error", err)
	}

	if err := r.finishInit(); err != nil {
		return nil, err
	}

	var boxes []string

	for u := range t.units() {
		if u.kind == kindBox {
			boxes = append(boxes, u.name)
		}
	}

	slices.Sort(boxes)

	return &Joined{Boxes: boxes}, nil
}

// checkNoBoxes refuses to join from a data directory with boxes of its own:
// one with a private key, or with a file the repository, whose tree is t,
// does not have as it is here. A join cut short leaves the repository's
// files, which are not this machine's own.
func (r *Repo) checkNoBoxes(ctx context.Context, t tree) error {
	boxes, err := localBoxes(r.dir)
	if err != nil {
		return err
	}

	units := t.units()

	var own []string

	for _, box := range boxes {
		u := unit{kind: kindBox, name: box}

		mine, err := r.ownFiles(ctx, u, units[u])
		if err != nil {
			return err
		}

		if mine {
			own = append(own, box)
		}
	}

	if len(own) > 0 {
		return fmt.Errorf("%w: %s; the repository has codebox's state already, which only a data "+
			"directory with no boxes can join: move them aside, or join from another data directory", ErrNotEmpty,
			strings.Join(own, ", "))
	}

	return nil
}

// ownFiles reports whether the box u has files here of its own: a private
// key, or a file theirs, the repository's version, does not have as it is.
func (r *Repo) ownFiles(ctx context.Context, u unit, theirs snapshot) (bool, error) {
	if _, err := os.Lstat(filepath.Join(r.dir, u.name, "ssh", "id_ed25519")); err == nil {
		return true, nil
	}

	blobs, err := r.contents(ctx, theirs)
	if err != nil {
		return false, err
	}

	for _, p := range u.livePaths() {
		data, err := os.ReadFile(filepath.Join(r.dir, p)) //nolint:gosec // G304: a shared file's path.

		switch theirsData, tracked := blobs[p]; {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return false, err
		case !tracked || theirsData != string(data):
			return true, nil
		}
	}

	return false, nil
}

// checkProfiles refuses to join a repository with a profile of the same
// name as one of the data directory's, but different.
func (r *Repo) checkProfiles(ctx context.Context, t tree) error {
	var clashes []string

	for p, e := range t {
		u, _ := unitOf(p)
		if u.kind != kindProfile || strings.HasPrefix(p, conflictDir+"/") {
			continue
		}

		local, err := os.ReadFile(filepath.Join(r.dir, p)) //nolint:gosec // G304: a shared file's path.
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}

		if err != nil {
			return err
		}

		blobs, err := r.readBlobs(ctx, []string{e.oid})
		if err != nil {
			return err
		}

		if string(blobs[e.oid]) != string(local) {
			clashes = append(clashes, u.name)
		}
	}

	if len(clashes) > 0 {
		slices.Sort(clashes)

		return fmt.Errorf("the repository has profiles of the same names as this data directory's, but "+
			"different: %s; rename or remove them here first", strings.Join(clashes, ", "))
	}

	return nil
}
