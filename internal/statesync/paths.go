package statesync

import (
	"os"
	"path"
	"strings"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/profile"
)

// Files of the repository itself.
const (
	// markerFile marks a data directory whose state is shared, and says how.
	markerFile = ".codebox-state"

	// ignoreFile keeps everything but the shared files out of git status.
	ignoreFile = ".gitignore"

	// conflictDir holds a record of every box or profile changed
	// differently on two machines, which blocks it until resolved.
	conflictDir = ".conflicts"
)

// The files of a box that are shared: its state, the public half of its key
// pair, and the host key pinned for it. Its private key never is.
const (
	stateFile      = "state.json"
	publicKeyFile  = "ssh/id_ed25519.pub"
	knownHostsFile = "ssh/known_hosts"
)

// boxFiles are the files of a box that are shared, in its directory.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var boxFiles = []string{stateFile, publicKeyFile, knownHostsFile}

// unitKind is what a unit of shared state is.
type unitKind string

const (
	kindBox     unitKind = "box"
	kindProfile unitKind = "profile"
	kindMeta    unitKind = "meta"
)

// unit is what is merged as a whole: a box -- its state, public key, pinned
// host key and conflict record, together, so that one machine's resource IDs
// are never paired with another's key -- a profile and its conflict record,
// or a file of the repository itself.
type unit struct {
	kind unitKind
	name string
}

func (u unit) String() string {
	if u.kind == kindMeta {
		return u.name
	}

	return string(u.kind) + " " + u.name
}

// conflictPath returns the path of the unit's conflict record.
func (u unit) conflictPath() string {
	return conflictDir + "/" + string(u.kind) + "-" + u.name + ".json"
}

// livePaths returns the paths of the unit's own files, not its conflict
// record.
func (u unit) livePaths() []string {
	switch u.kind {
	case kindBox:
		paths := make([]string, len(boxFiles))
		for i, f := range boxFiles {
			paths[i] = u.name + "/" + f
		}

		return paths
	case kindProfile:
		return []string{"profiles/" + u.name + ".yaml"}
	default:
		return []string{u.name}
	}
}

// validProfile reports whether name is a profile's, as the profiles that
// are shared are named.
func validProfile(name string) bool { return profile.ValidateName(name) == nil }

// unitOf returns the unit a path in the repository belongs to, and whether
// it is one that is shared at all.
func unitOf(p string) (unit, bool) {
	if p != path.Clean(p) || strings.HasPrefix(p, "/") {
		return unit{}, false
	}

	switch p {
	case markerFile, ignoreFile:
		return unit{kind: kindMeta, name: p}, true
	}

	if rest, ok := strings.CutPrefix(p, conflictDir+"/"); ok {
		base, ok := strings.CutSuffix(rest, ".json")
		if !ok || strings.Contains(base, "/") {
			return unit{}, false
		}

		kind, name, ok := strings.Cut(base, "-")
		if !ok {
			return unit{}, false
		}

		switch unitKind(kind) {
		case kindBox:
			return unit{kind: kindBox, name: name}, boxname.Validate(name) == nil
		case kindProfile:
			return unit{kind: kindProfile, name: name}, validProfile(name)
		}

		return unit{}, false
	}

	if rest, ok := strings.CutPrefix(p, "profiles/"); ok {
		name, ok := strings.CutSuffix(rest, ".yaml")
		if !ok || !validProfile(name) {
			return unit{}, false
		}

		return unit{kind: kindProfile, name: name}, true
	}

	box, file, ok := strings.Cut(p, "/")
	if !ok || boxname.Validate(box) != nil || !contains(boxFiles, file) {
		return unit{}, false
	}

	return unit{kind: kindBox, name: box}, true
}

// filePerm returns the mode a shared file is written with, as codebox
// writes it: state and pinned host keys owner-only, and so conflict records,
// which hold boxes' state; the rest readable.
func filePerm(p string) os.FileMode {
	switch {
	case strings.HasSuffix(p, "/"+stateFile), strings.HasSuffix(p, "/"+knownHostsFile),
		strings.HasPrefix(p, conflictDir+"/"):
		return 0o600
	default:
		return 0o644
	}
}

// ignoreContents is the repository's .gitignore: everything but the shared
// files is ignored, so that git status shows nothing else. It is one of
// three guards on what is shared: codebox stages files by their paths alone,
// never all of them, and checks every commit it sends or receives.
const ignoreContents = `# Written by codebox: only these files are shared. Do not edit.
/*
!/.gitignore
!/.codebox-state
!/*/
/.locks/
/mutagen/
/*/*
!/.conflicts/*.json
!/profiles/*.yaml
!/*/state.json
!/*/ssh/
/*/ssh/*
!/*/ssh/id_ed25519.pub
!/*/ssh/known_hosts
`
