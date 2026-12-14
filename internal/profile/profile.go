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
// starting and ending with a letter or digit, up to 63 characters. Every
// resource of a box records its profile's name, in a label, and that is what
// every provider's labels can hold.
var namePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)

// ValidateName refuses a name no profile can have.
func ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("invalid profile name %q: a profile's name has letters, digits, '.', '_' and '-', "+
			"starts and ends with a letter or digit, and has at most 63 characters", name)
	}

	return nil
}

// Load reads and parses a named profile from the data directory.
// The file is expected at <dataDir>/profiles/<name>.yaml, and its name must
// be valid (see ValidateName).
//
// Parsing is strict: an unknown top-level key is an error rather than being
// silently ignored, so a typo such as "packagess:" is reported instead of
// yielding a profile with no packages.
func Load(dataDir, name string) (*Profile, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}

	path := filepath.Join(dataDir, "profiles", name+".yaml")

	data, err := os.ReadFile(path) //nolint:gosec // G304: a validated name in the user's own data directory.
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
