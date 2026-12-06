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

	"gopkg.in/yaml.v3"
)

// Profile describes additional packages to install on a codebox.
type Profile struct {
	// Packages lists OS package names to install alongside the baseline set.
	Packages []string `yaml:"packages"`
}

// Dir returns the path to the profiles directory within the data directory.
func Dir(dataDir string) string {
	return filepath.Join(dataDir, "profiles")
}

// Path returns the path to a named profile YAML file.
func Path(dataDir, name string) string {
	return filepath.Join(Dir(dataDir), name+".yaml")
}

// Load reads and parses a named profile from the data directory.
// The file is expected at <dataDir>/profiles/<name>.yaml.
//
// Parsing is strict: an unknown top-level key is an error rather than being
// silently ignored, so a typo such as "packagess:" is reported instead of
// yielding a profile with no packages.
func Load(dataDir, name string) (*Profile, error) {
	path := Path(dataDir, name)

	// The name is the user's own --profile choice, read with the user's own
	// permissions, so a name that reaches outside the profiles directory
	// crosses no boundary; it simply fails to load.
	data, err := os.ReadFile(path) //nolint:gosec // G304: a path the user chose, read as the user.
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
