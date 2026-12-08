package statesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

// Candidate is a version of a box or profile set aside in a conflict.
type Candidate struct {
	ID, Host, SavedAt string
	Deleted           bool

	// Files are its files, by path in the data directory.
	Files map[string]string
}

// Conflict is a box or profile changed differently on two machines,
// blocked until one version is chosen: the one its files hold, which stayed,
// or one of the candidates set aside.
type Conflict struct {
	// Kind is "box" or "profile".
	Kind, Name string

	// Current are its files as they are, by path; none if it was deleted.
	Current    map[string]string
	Candidates []Candidate
}

// Conflicts returns the boxes and profiles blocked in the data directory
// dataDir. A data directory whose state is not shared has none.
func Conflicts(dataDir string) ([]Conflict, error) {
	return readConflicts(dataDir)
}

// Blocked reports whether the box name is blocked by a conflict, in the
// data directory dataDir. A data directory whose state is not shared has
// none.
func Blocked(dataDir, name string) (bool, error) {
	u := unit{kind: kindBox, name: name}

	_, err := os.Stat(filepath.Join(dataDir, u.conflictPath()))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	return err == nil, err
}

// ProfileBlocked reports whether the profile name is blocked by a conflict.
func ProfileBlocked(dataDir, name string) (bool, error) {
	u := unit{kind: kindProfile, name: name}

	_, err := os.Stat(filepath.Join(dataDir, u.conflictPath()))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	return err == nil, err
}

func readConflicts(dir string) ([]Conflict, error) {
	entries, err := os.ReadDir(filepath.Join(dir, conflictDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	var conflicts []Conflict

	for _, e := range entries {
		p := conflictDir + "/" + e.Name()

		u, ok := unitOf(p)
		if !ok {
			continue
		}

		c, err := readConflict(dir, u)
		if err != nil {
			return nil, err
		}

		conflicts = append(conflicts, c)
	}

	return conflicts, nil
}

func readConflict(dir string, u unit) (Conflict, error) {
	data, err := os.ReadFile(filepath.Join(dir, u.conflictPath())) //nolint:gosec // G304: a shared file's path.
	if err != nil {
		return Conflict{}, err
	}

	var rec conflictRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return Conflict{}, fmt.Errorf("reading %s: %w", u.conflictPath(), err)
	}

	c := Conflict{Kind: string(u.kind), Name: u.name, Current: map[string]string{}}

	for _, p := range u.livePaths() {
		data, err := os.ReadFile(filepath.Join(dir, p)) //nolint:gosec // G304: a shared file's path.

		switch {
		case err == nil:
			c.Current[p] = string(data)
		case !errors.Is(err, fs.ErrNotExist):
			return Conflict{}, err
		}
	}

	for _, cand := range rec.Candidates {
		c.Candidates = append(c.Candidates, Candidate(cand))
	}

	return c, nil
}

// Status is how the data directory's shared state stands.
type Status struct {
	Dir, Remote, Branch string

	// FetchErr is why the repository could not be fetched, if it could
	// not: Ahead and Behind are then as of the last fetch.
	FetchErr      error
	Ahead, Behind int

	// Uncommitted are the shared files changed here, and not yet
	// committed.
	Uncommitted []string

	// Interrupted is set while a merge cut short is to be finished.
	Interrupted bool

	Conflicts []Conflict

	// ConflictsErr is why the conflicts could not all be read, if they
	// could not.
	ConflictsErr error
}

// Status reports how the shared state stands. It changes nothing, and gives
// what it can even when the repository cannot be reached, or a step fails.
func (r *Repo) Status(ctx context.Context) Status {
	st := Status{Dir: r.dir, Branch: r.branch}

	if remote, err := r.git.out(ctx, "remote", "get-url", "origin"); err == nil {
		st.Remote = remote
	}

	// Under the lock, as every command fetches: two fetches at once would
	// fail to update the same ref.
	unlock, err := r.lock(ctx)
	if err == nil {
		err = r.fetch(ctx)

		ignore(unlock())
	}

	st.FetchErr = err

	if head, err := r.head(ctx); err == nil && head != "" {
		if tip, err := r.remoteTip(ctx); err == nil && tip != "" {
			if out, err := r.git.out(ctx, "rev-list", "--left-right", "--count", head+"..."+tip); err == nil {
				if _, err := fmt.Sscanf(out, "%d %d", &st.Ahead, &st.Behind); err != nil {
					st.Ahead, st.Behind = 0, 0
				}
			}
		}
	}

	out, err := r.git.run(ctx, nil, "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all")
	if err == nil {
		for _, rec := range strings.Split(string(out), "\x00") {
			if len(rec) > 3 && isShared(rec[3:]) {
				st.Uncommitted = append(st.Uncommitted, rec[3:])
			}
		}
	}

	_, err = os.Stat(r.journalPath())
	st.Interrupted = err == nil

	st.Conflicts, st.ConflictsErr = readConflicts(r.dir)

	return st
}

// Resolution is the choice made for a conflict, which confirm is asked
// about before anything is changed.
type Resolution struct {
	Conflict Conflict

	// Keep is "current" or a candidate's ID.
	Keep string
}

// Resolve unblocks the box, or profile -- "profile:<name>" -- what, keeping
// the version keep: "current", what its files hold, or a candidate's ID.
// It brings the state up to date first, unless offline; confirm is then
// asked, with the conflict as it is, whether to go on. The choice is
// committed and sent; one another machine makes meanwhile makes a conflict
// again, and nothing is lost.
func (r *Repo) Resolve(
	ctx context.Context, what, keep string, offline bool, confirm func(Resolution) (bool, error),
) error {
	u, err := parseUnit(what)
	if err != nil {
		return err
	}

	if err := r.Pull(ctx); err != nil && !offlineOK(offline, err) {
		return err
	}

	c, _, err := r.choose(u, keep)
	if err != nil {
		return err
	}

	// Asked without the lock, which commands wait for only so long.
	if ok, err := confirm(Resolution{Conflict: c, Keep: keep}); err != nil || !ok {
		return err
	}

	unlock, err := r.lock(ctx)
	if err != nil {
		return err
	}

	defer func() { ignore(unlock()) }()

	// What was confirmed is what is resolved: a conflict changed meanwhile,
	// by a command bringing the state up to date, is asked about again.
	now, chosen, err := r.choose(u, keep)
	if err != nil || !reflect.DeepEqual(now, c) {
		return errors.Join(err, fmt.Errorf("the versions of %s changed meanwhile; run the command again", u))
	}

	target, err := r.resolved(ctx, u, keep, chosen)
	if err != nil {
		return err
	}

	// Brought to the work tree as a merge is, under the unit's lock, with a
	// journal: a resolve cut short is finished, not committed half done.
	if err := r.apply(ctx, target, false); err != nil {
		return err
	}

	err = r.pushOnce(ctx)
	if errors.Is(err, errRejected) {
		if err := r.fetch(ctx); err != nil {
			return err
		}

		if err := r.mergeRemote(ctx); err != nil {
			return err
		}

		err = r.pushOnce(ctx)
	}

	if err != nil && offline && errors.Is(err, ErrUnreachable) {
		r.log.Warn("the resolution is kept here, and sent by the next command", "error", err)

		return nil
	}

	return err
}

// offlineOK reports whether err, from bringing the state up to date, is one
// --offline gets past: the repository unreachable, or a box busy -- not a
// merge cut short and not finished, nor anything unsound.
func offlineOK(offline bool, err error) bool {
	return offline && !errors.Is(err, ErrInterrupted) &&
		(errors.Is(err, ErrUnreachable) || errors.Is(err, ErrBusy))
}

// resolved returns a commit on the branch in which u is unblocked, keeping
// chosen, or its current version if chosen is nil.
func (r *Repo) resolved(ctx context.Context, u unit, keep string, chosen *Candidate) (string, error) {
	head, err := r.head(ctx)
	if err != nil {
		return "", err
	}

	t, err := r.readTree(ctx, head)
	if err != nil {
		return "", err
	}

	delete(t, u.conflictPath())

	if chosen != nil {
		for _, p := range u.livePaths() {
			delete(t, p)
		}

		for p, content := range chosen.Files {
			oid, err := r.hashObject(ctx, []byte(content))
			if err != nil {
				return "", err
			}

			t[p] = entry{mode: "100644", oid: oid}
		}
	}

	treeOID, err := r.writeTree(ctx, t)
	if err != nil {
		return "", err
	}

	return r.git.out(ctx, "commit-tree", treeOID, "-p", head, "-m",
		fmt.Sprintf("Resolve %s, keeping %s, on %s", u, keep, r.host))
}

// choose returns the conflict that blocks u, and the candidate of it keep
// names, or nil to keep the current version.
func (r *Repo) choose(u unit, keep string) (Conflict, *Candidate, error) {
	c, err := readConflict(r.dir, u)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil, fmt.Errorf("%s is not blocked by a conflict", u)
	}

	if err != nil || keep == "current" {
		return c, nil, err
	}

	i := slices.IndexFunc(c.Candidates, func(x Candidate) bool { return x.ID == keep })
	if i < 0 {
		return c, nil, fmt.Errorf("%s has no version %q set aside; 'codebox state status' lists them", u, keep)
	}

	return c, &c.Candidates[i], nil
}

// parseUnit returns the unit what names: a box, or "profile:<name>".
func parseUnit(what string) (unit, error) {
	var p string
	if name, ok := strings.CutPrefix(what, "profile:"); ok {
		p = "profiles/" + name + ".yaml"
	} else {
		p = what + "/" + stateFile
	}

	u, ok := unitOf(p)
	if !ok {
		return unit{}, fmt.Errorf("%q names no box, nor profile:<name>", what)
	}

	return u, nil
}

// Summary returns the lines that tell the versions of a box apart: its
// status, VM, address and resources, as each records them.
func Summary(files map[string]string) []string {
	data, ok := files[firstState(files)]
	if !ok {
		return nil
	}

	var st struct {
		Status       string            `json:"status"`
		VMID         string            `json:"vm_id"`
		IP           string            `json:"ip"`
		ProviderData map[string]string `json:"provider_data"`
		UpdatedAt    time.Time         `json:"updated_at"`
	}

	if json.Unmarshal([]byte(data), &st) != nil {
		return []string{"(state not readable)"}
	}

	lines := []string{fmt.Sprintf("status %s, VM %q, IP %q, updated %s", st.Status, st.VMID, st.IP,
		st.UpdatedAt.UTC().Format(time.RFC3339))}

	for _, k := range slices.Sorted(maps.Keys(st.ProviderData)) {
		lines = append(lines, fmt.Sprintf("%s: %s", k, st.ProviderData[k]))
	}

	return lines
}

func firstState(files map[string]string) string {
	for p := range files {
		if strings.HasSuffix(p, "/"+stateFile) {
			return p
		}
	}

	return ""
}
