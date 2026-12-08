// Package profile loads box profiles that specify additional packages to
// install via cloud-init when creating a new codebox.
package profile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"gopkg.in/yaml.v3"
)

// Profile describes additional packages to install on a codebox.
type Profile struct {
	// Packages lists OS package names to install alongside the baseline set.
	Packages []string `yaml:"packages"`
}

// namePattern matches a profile's name: letters, digits, '.', '_' and '-',
// starting with a letter or digit, so that one name is one file, in the
// profiles directory.
var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ValidateName reports whether name is usable as a profile's name.
//
// A name is a file in the profiles directory, and the profile a box is
// created with is recorded in its state, which can come from another
// machine's (see statesync): so no name reaches outside the directory, and
// no two names are the same file -- "./py" and "py", say.
func ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("profile name %q is invalid: use letters, digits, '.', '_' and '-', starting with a "+
			"letter or digit, up to 63 characters", name)
	}

	return nil
}

// Load reads and parses a named profile from the data directory.
// The file is expected at <dataDir>/profiles/<name>.yaml.
//
// Parsing is strict: an unknown top-level key is an error rather than being
// silently ignored, so a typo such as "packagess:" is reported instead of
// yielding a profile with no packages.
func Load(dataDir, name string) (*Profile, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}

	path := filepath.Join(dataDir, "profiles", name+".yaml")

	data, err := os.ReadFile(path) //nolint:gosec // G304: a validated name, in the profiles directory.
	if err != nil {
		return nil, fmt.Errorf("reading profile %q: %w", name, err)
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var p Profile

	if err := dec.Decode(&p); err != nil {
		// An empty file is a valid, if pointless, profile.
		if errors.Is(err, io.EOF) {
			return &p, nil
		}

		return nil, fmt.Errorf("parsing profile %q: %w", name, err)
	}

	return &p, nil
}
