package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sync"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// errNoSuchBox is returned when a box has no local state.
var errNoSuchBox = errors.New("no such codebox")

// errDeletedBox explains that a box's cloud resources were deleted with
// 'rm --keep-local', so there is nothing in the cloud to act on.
func errDeletedBox(name string) error {
	return fmt.Errorf("codebox %q has no cloud resources: they were deleted with 'rm --keep-local'; "+
		"'codebox up %s' creates it again", name, name)
}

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

// lockBox takes a box's lock, failing at once if another codebox process
// holds it. The returned release logs a failure to unlock; it may be called
// early, and again by a deferred call.
func lockBox(dataDir, name string, log *slog.Logger) (release func(), err error) {
	unlock, err := state.LockBox(dataDir, name)
	if err != nil {
		return nil, err
	}

	return releaser(unlock, log), nil
}

// lockBoxWait is lockBox, but waits while another codebox process holds the
// lock, until ctx is done.
func lockBoxWait(ctx context.Context, dataDir, name string, log *slog.Logger) (release func(), err error) {
	unlock, err := state.LockBoxWait(ctx, dataDir, name)
	if err != nil {
		return nil, err
	}

	return releaser(unlock, log), nil
}

func releaser(unlock state.Unlock, log *slog.Logger) func() {
	return sync.OnceFunc(func() {
		if err := unlock(); err != nil {
			log.Warn("releasing box lock", "error", err)
		}
	})
}

// boxProvider returns a box's provider, and its configuration as given by the
// command's flags.
func boxProvider(cmd *cobra.Command, reg *provider.Registry, st *state.Box) (provider.Provider, provider.Config, error) {
	p, err := reg.Get(st.Provider)
	if err != nil {
		return nil, nil, fmt.Errorf("getting provider: %w", err)
	}

	cfg, err := p.ParseConfig(cmd.Flags())
	if err != nil {
		return nil, nil, err
	}

	return p, cfg, nil
}
