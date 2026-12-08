package statesync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

// snapshot is a unit's files in a tree, by path: its own and its conflict
// record.
type snapshot map[string]entry

// units returns the tree's files, by the unit each belongs to.
func (t tree) units() map[unit]snapshot {
	units := map[unit]snapshot{}

	for p, e := range t {
		u, ok := unitOf(p)
		if !ok {
			continue
		}

		if units[u] == nil {
			units[u] = snapshot{}
		}

		units[u][p] = e
	}

	return units
}

// live returns the snapshot without its conflict record.
func (s snapshot) live(u unit) snapshot {
	out := snapshot{}

	for p, e := range s {
		if p != u.conflictPath() {
			out[p] = e
		}
	}

	return out
}

func (s snapshot) equal(o snapshot) bool { return maps.Equal(s, o) }

// conflictRecord is the record of a box or profile changed differently on
// two machines: the versions set aside, as candidates, while the unit's
// files hold the one that stayed.
type conflictRecord struct {
	Unit       string      `json:"unit"`
	Candidates []candidate `json:"candidates"`
}

// candidate is a version of a box or profile set aside in a conflict.
type candidate struct {
	// ID identifies it: the commit it was taken from. Host is the machine
	// that set it aside, which only labels it: two clones may share a
	// name.
	ID      string `json:"id"`
	Host    string `json:"host"`
	SavedAt string `json:"saved_at"`

	// Deleted is set for a version in which the unit was deleted; Files
	// holds its files otherwise, by path.
	Deleted bool              `json:"deleted,omitempty"`
	Files   map[string]string `json:"files,omitempty"`
}

// integrate merges theirs, origin's branch, into ours, and returns the
// commit to bring the branch to, and the units it blocks. One that is an
// ancestor of the other is merged by taking the other; otherwise every unit
// is merged three ways, from their common ancestor: one changed on one side
// alone takes that side; one changed differently on both is a conflict.
// Unrelated histories are refused, not guessed at.
func (r *Repo) integrate(ctx context.Context, ours, theirs string) (string, []unit, error) {
	if ours == "" || ours == theirs {
		return theirs, nil, nil
	}

	if behind, err := r.isAncestor(ctx, theirs, ours); err != nil || behind {
		return ours, nil, err
	}

	if ahead, err := r.isAncestor(ctx, ours, theirs); err != nil || ahead {
		return theirs, nil, err
	}

	base, err := r.git.out(ctx, "merge-base", ours, theirs)
	if err != nil || base == "" {
		return "", nil, fmt.Errorf("%w: this machine's state and the repository's share no history; "+
			"one of them was rewritten", ErrIntegrity)
	}

	trees := make([]tree, 3)

	for i, rev := range []string{base, ours, theirs} {
		if trees[i], err = r.readTree(ctx, rev); err != nil {
			return "", nil, err
		}
	}

	b, o, t := trees[0].units(), trees[1].units(), trees[2].units()

	all := map[unit]bool{}

	for _, m := range []map[unit]snapshot{b, o, t} {
		for u := range m {
			all[u] = true
		}
	}

	merged := tree{}

	var blocked []unit

	units := slices.SortedFunc(maps.Keys(all), func(a, b unit) int { return strings.Compare(a.String(), b.String()) })

	for _, u := range units {
		var result snapshot

		switch {
		case o[u].equal(t[u]), t[u].equal(b[u]):
			result = o[u]
		case o[u].equal(b[u]):
			result = t[u]
		case u.kind == kindMeta:
			return "", nil, fmt.Errorf("%w: %s was changed differently here and in the repository",
				ErrIntegrity, u.name)
		default:
			same, err := r.sameChange(ctx, u, o[u], t[u])
			if err != nil {
				return "", nil, err
			}

			if same {
				result = t[u]

				break
			}

			if result, err = r.conflict(ctx, u, o[u], t[u], ours); err != nil {
				return "", nil, err
			}

			blocked = append(blocked, u)
		}

		maps.Copy(merged, result)
	}

	treeOID, err := r.writeTree(ctx, merged)
	if err != nil {
		return "", nil, err
	}

	commit, err := r.git.out(ctx, "commit-tree", treeOID, "-p", ours, "-p", theirs,
		"-m", "Merge the shared state on "+r.host)
	if err != nil {
		return "", nil, err
	}

	return commit, blocked, nil
}

// sameChange reports whether two versions of the unit u are the same change,
// made on two machines: those of a box that differ only in when its state
// was last updated, as two machines that each stopped it record. The one the
// repository has is kept.
func (r *Repo) sameChange(ctx context.Context, u unit, ours, theirs snapshot) (bool, error) {
	statePath := u.name + "/" + stateFile

	if u.kind != kindBox || len(ours) != len(theirs) {
		return false, nil
	}

	for p, e := range ours {
		if other, ok := theirs[p]; !ok || p != statePath && other != e {
			return false, nil
		}
	}

	o, ok := ours[statePath]
	if !ok {
		return false, nil
	}

	t := theirs[statePath]

	blobs, err := r.readBlobs(ctx, []string{o.oid, t.oid})
	if err != nil {
		return false, err
	}

	// As numbers are, not as float64s, which can take two for the same.
	decode := func(data []byte) (map[string]any, error) {
		var v map[string]any

		d := json.NewDecoder(bytes.NewReader(data))
		d.UseNumber()

		return v, d.Decode(&v)
	}

	a, errA := decode(blobs[o.oid])
	b, errB := decode(blobs[t.oid])

	if errA != nil || errB != nil {
		return false, nil
	}

	delete(a, "updated_at")
	delete(b, "updated_at")

	return reflect.DeepEqual(a, b), nil
}

// conflict returns the unit u as a conflict between ours and theirs leaves
// it: theirs, with ours set aside in its conflict record, with whatever
// either had set aside already. Nothing either had is lost.
func (r *Repo) conflict(ctx context.Context, u unit, ours, theirs snapshot, oursCommit string) (snapshot, error) {
	rec := conflictRecord{Unit: u.String()}

	for _, side := range []snapshot{theirs, ours} {
		e, ok := side[u.conflictPath()]
		if !ok {
			continue
		}

		var sideRec conflictRecord
		if err := r.readJSON(ctx, e.oid, &sideRec); err != nil {
			return nil, err
		}

		for _, c := range sideRec.Candidates {
			if !slices.ContainsFunc(rec.Candidates, func(x candidate) bool { return x.ID == c.ID }) {
				rec.Candidates = append(rec.Candidates, c)
			}
		}
	}

	id := oursCommit[:min(12, len(oursCommit))]

	if !ours.live(u).equal(theirs.live(u)) && !slices.ContainsFunc(rec.Candidates, func(x candidate) bool {
		return x.ID == id
	}) {
		c := candidate{
			ID: id, Host: r.host, SavedAt: time.Now().UTC().Format(time.RFC3339),
			Deleted: len(ours.live(u)) == 0,
		}

		if !c.Deleted {
			files, err := r.contents(ctx, ours.live(u))
			if err != nil {
				return nil, err
			}

			c.Files = files
		}

		rec.Candidates = append(rec.Candidates, c)
	}

	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, err
	}

	recOID, err := r.hashObject(ctx, append(data, '\n'))
	if err != nil {
		return nil, err
	}

	result := theirs.live(u)
	result[u.conflictPath()] = entry{mode: "100644", oid: recOID}

	return result, nil
}

// hashObject writes data to the repository as a blob, and returns its ID.
func (r *Repo) hashObject(ctx context.Context, data []byte) (string, error) {
	out, err := r.git.run(ctx, data, "hash-object", "-w", "--stdin", "--no-filters")

	return strings.TrimSpace(string(out)), err
}

// contents returns the contents of the snapshot's files, by path.
func (r *Repo) contents(ctx context.Context, s snapshot) (map[string]string, error) {
	oids := make([]string, 0, len(s))
	for _, e := range s {
		oids = append(oids, e.oid)
	}

	blobs, err := r.readBlobs(ctx, oids)
	if err != nil {
		return nil, err
	}

	files := map[string]string{}
	for p, e := range s {
		files[p] = string(blobs[e.oid])
	}

	return files, nil
}

// readJSON decodes the blob oid into v.
func (r *Repo) readJSON(ctx context.Context, oid string, v any) error {
	blobs, err := r.readBlobs(ctx, []string{oid})
	if err != nil {
		return err
	}

	return json.Unmarshal(blobs[oid], v)
}

// writeTree writes t to the repository as a tree, through an index of its
// own, and returns its ID.
func (r *Repo) writeTree(ctx context.Context, t tree) (string, error) {
	index := filepath.Join(r.dir, ".git", "codebox-merge-index")
	defer func() { ignore(os.Remove(index)) }()

	g := *r.git
	g.index = index

	if _, err := g.run(ctx, nil, "read-tree", "--empty"); err != nil {
		return "", err
	}

	var info bytes.Buffer

	for _, p := range slices.Sorted(maps.Keys(t)) {
		fmt.Fprintf(&info, "%s %s\t%s\n", t[p].mode, t[p].oid, p)
	}

	if _, err := g.run(ctx, info.Bytes(), "update-index", "--add", "--index-info"); err != nil {
		return "", err
	}

	return g.out(ctx, "write-tree")
}
