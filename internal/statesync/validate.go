package statesync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ErrIntegrity reports shared state that codebox will not send or take: a
// file that is not one of the shared ones, a link, or what looks like a
// private key. --offline does not get past it.
var ErrIntegrity = errors.New("shared state that codebox will not send or take")

// entry is a file in a tree: its mode, and its blob's ID.
type entry struct {
	mode string
	oid  string
}

// tree is a commit's files, by path.
type tree map[string]entry

// maxFileSize bounds a shared file: a box's state is a few kilobytes, and a
// file larger than this is not codebox's.
const maxFileSize = 1 << 20

// readTree returns the files of the tree-ish rev, or of no tree for "". A
// file larger than maxFileSize is an ErrIntegrity: it is not read.
func (r *Repo) readTree(ctx context.Context, rev string) (tree, error) {
	t := tree{}
	if rev == "" {
		return t, nil
	}

	out, err := r.git.run(ctx, nil, "ls-tree", "-r", "-z", "-l", "--full-tree", rev)
	if err != nil {
		return nil, err
	}

	for _, line := range bytes.Split(out, []byte{0}) {
		if len(line) == 0 {
			continue
		}

		meta, p, ok := bytes.Cut(line, []byte{'\t'})
		if !ok {
			return nil, fmt.Errorf("reading tree %s: %q", rev, line)
		}

		fields := strings.Fields(string(meta))
		if len(fields) != 4 {
			return nil, fmt.Errorf("reading tree %s: %q", rev, line)
		}

		if fields[1] != "blob" {
			return nil, fmt.Errorf("%w: %s in %s is a %s", ErrIntegrity, p, rev, fields[1])
		}

		if size, err := strconv.Atoi(fields[3]); err != nil || size > maxFileSize {
			return nil, fmt.Errorf("%w: %s in %s is %s bytes, larger than any file codebox shares",
				ErrIntegrity, p, rev, fields[3])
		}

		t[string(p)] = entry{mode: fields[0], oid: fields[2]}
	}

	return t, nil
}

// readBlobs returns the contents of the blobs oids.
func (r *Repo) readBlobs(ctx context.Context, oids []string) (map[string][]byte, error) {
	contents := map[string][]byte{}

	slices.Sort(oids)
	oids = slices.Compact(oids)

	if len(oids) == 0 {
		return contents, nil
	}

	out, err := r.git.run(ctx, []byte(strings.Join(oids, "\n")+"\n"), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}

	rd := bufio.NewReader(bytes.NewReader(out))

	for range oids {
		header, err := rd.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("reading blobs: %w", err)
		}

		fields := strings.Fields(header)
		if len(fields) != 3 {
			return nil, fmt.Errorf("reading blobs: %q", header)
		}

		size, err := strconv.Atoi(fields[2])
		if err != nil {
			return nil, fmt.Errorf("reading blobs: %q", header)
		}

		data := make([]byte, size+1)
		if _, err := io.ReadFull(rd, data); err != nil {
			return nil, fmt.Errorf("reading blob %s: %w", fields[0], err)
		}

		contents[fields[0]] = data[:size]
	}

	return contents, nil
}

// validateTree refuses a tree with anything codebox does not share: a path
// that is not a shared file, a link or an executable, a private key in any
// file, a public key file that does not hold a public key alone, a box's
// state that names another box, or a marker codebox cannot read.
func (r *Repo) validateTree(ctx context.Context, rev string, t tree) error {
	oids := make([]string, 0, len(t))

	for p, e := range t {
		if _, ok := unitOf(p); !ok {
			return fmt.Errorf("%w: %s in %s is not a file codebox shares", ErrIntegrity, p, rev)
		}

		if e.mode != "100644" {
			return fmt.Errorf("%w: %s in %s has mode %s, not a plain file's", ErrIntegrity, p, rev, e.mode)
		}

		if !r.validated[e.oid+" "+p] {
			oids = append(oids, e.oid)
		}
	}

	if _, ok := t[markerFile]; !ok {
		return fmt.Errorf("%w: %s has no %s: it is not codebox's shared state", ErrIntegrity, rev, markerFile)
	}

	if _, ok := t[ignoreFile]; !ok {
		return fmt.Errorf("%w: %s has no %s, which keeps what is not shared out of it", ErrIntegrity, rev, ignoreFile)
	}

	contents, err := r.readBlobs(ctx, oids)
	if err != nil {
		return err
	}

	for p, e := range t {
		data, ok := contents[e.oid]
		if !ok {
			continue
		}

		if err := validateFile(p, data); err != nil {
			return fmt.Errorf("%w: %s in %s: %w", ErrIntegrity, p, rev, err)
		}

		// A marker for another branch would have every command refuse the
		// data directory once it is taken.
		if p == markerFile {
			if m, err := parseMarker(data); err != nil || m.Branch != r.branch {
				return fmt.Errorf("%w: %s in %s names the branch %q, not %q", ErrIntegrity, p, rev, m.Branch, r.branch)
			}
		}

		r.validated[e.oid+" "+p] = true
	}

	return nil
}

// validateFile checks the contents of a shared file, at path p.
func validateFile(p string, data []byte) error {
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return errors.New("it holds what looks like a private key")
	}

	u, _ := unitOf(p)

	switch {
	case p == markerFile:
		_, err := parseMarker(data)

		return err

	case p == ignoreFile:
		if string(data) != ignoreContents {
			return errors.New("it is not the .gitignore codebox writes")
		}

	case strings.HasPrefix(p, conflictDir+"/"):
		var rec conflictRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			return fmt.Errorf("not a conflict record: %w", err)
		}

		if err := checkRecord(u, rec); err != nil {
			return err
		}

		for _, c := range rec.Candidates {
			for f, content := range c.Files {
				if fu, ok := unitOf(f); !ok || fu != u || strings.HasPrefix(f, conflictDir+"/") {
					return fmt.Errorf("candidate %s holds %s, which is not a file of %s", c.ID, f, u)
				}

				if err := validateFile(f, []byte(content)); err != nil {
					return fmt.Errorf("candidate %s: %w", c.ID, err)
				}
			}
		}

	case strings.HasSuffix(p, "/"+publicKeyFile):
		_, _, options, rest, err := ssh.ParseAuthorizedKey(data)
		if err != nil || options != nil || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(bytes.TrimSpace(data), []byte("\n")) != 0 {
			return errors.New("it does not hold one public key alone")
		}

	case strings.HasSuffix(p, "/"+stateFile):
		var st struct {
			Name string `json:"name"`
		}

		if err := json.Unmarshal(data, &st); err != nil {
			return fmt.Errorf("not a box's state: %w", err)
		}

		if st.Name != u.name {
			return fmt.Errorf("it is the state of box %q, not of %q", st.Name, u.name)
		}
	}

	return nil
}

// candidateID matches the ID of a version set aside: the start of a commit's,
// or of the files' digest.
var candidateID = regexp.MustCompile(`^[0-9a-f]{12}$`)

// checkRecord checks the conflict record rec, of the unit u: it is the
// unit's, and each of its versions is told apart by an ID of its own, and is
// either deleted or has files.
func checkRecord(u unit, rec conflictRecord) error {
	if rec.Unit != u.String() {
		return fmt.Errorf("it is the record of %q, not of %s", rec.Unit, u)
	}

	seen := map[string]bool{}

	for _, c := range rec.Candidates {
		switch {
		case !candidateID.MatchString(c.ID) || seen[c.ID]:
			return fmt.Errorf("version %q is not identified, or not alone in being so", c.ID)
		case c.Deleted == (len(c.Files) > 0):
			return fmt.Errorf("version %s is neither deleted nor has files, or is both", c.ID)
		}

		seen[c.ID] = true
	}

	return nil
}

// validateRange validates every commit from, exclusive, to to, inclusive:
// all of them are sent, or taken, not only the last, and an earlier one's
// files are as much in the repository as the last one's.
func (r *Repo) validateRange(ctx context.Context, from, to string) error {
	args := []string{"rev-list", to}
	if from != "" {
		args = append(args, "^"+from)
	}

	out, err := r.git.out(ctx, args...)
	if err != nil {
		return err
	}

	for _, commit := range strings.Fields(out) {
		t, err := r.readTree(ctx, commit)
		if err != nil {
			return err
		}

		if err := r.validateTree(ctx, commit, t); err != nil {
			return err
		}
	}

	return nil
}
