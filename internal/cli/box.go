package cli

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/state"
)

// errNoSuchBox is returned when a box has no local state.
var errNoSuchBox = errors.New("no such codebox")

// loadBox reads a box's state, reporting a missing box in terms the user can
// act on.
//
// state.Load wraps the underlying os error, so callers previously surfaced
// three layers of implementation detail for a simple typo:
//
//	loading state: reading state file: open /home/u/.codebox/mybx/state.json: no such file or directory
func loadBox(stateFile, name string) (*state.Box, error) {
	st, err := state.Load(stateFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w %q (run 'codebox ls' to see available boxes)", errNoSuchBox, name)
		}

		return nil, fmt.Errorf("loading state for %q: %w", name, err)
	}

	return st, nil
}

// loadBoxByName resolves a box from the data directory by name.
func loadBoxByName(dataDir, name string) (*state.Box, error) {
	return loadBox(state.Path(datadir.BoxDir(dataDir, name)), name)
}

// loadRunningBox resolves a box and requires it to be running.
//
// The error names the actual status and the command that fixes it; previously
// it said only "codebox X is not running", which left the user guessing.
func loadRunningBox(dataDir, name string) (*state.Box, error) {
	st, err := loadBoxByName(dataDir, name)
	if err != nil {
		return nil, err
	}

	if st.Status != state.StatusUp {
		return nil, fmt.Errorf("codebox %q is not running (status: %s); start it with 'codebox up %s'",
			name, st.Status, name)
	}

	return st, nil
}
