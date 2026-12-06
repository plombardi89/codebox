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
	"github.com/plombardi89/codebox/internal/sshkey"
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

// noSuchBox reports that a box has no local state.
func noSuchBox(name string) error {
	return fmt.Errorf("%w %q (run 'codebox ls' to see available boxes)", errNoSuchBox, name)
}

// loadBoxByName reads a box's state from the data directory, reporting a
// missing box in terms the user can act on rather than as a missing file.
func loadBoxByName(dataDir, name string) (*state.Box, error) {
	st, err := state.Load(state.Path(datadir.BoxDir(dataDir, name)))

	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, noSuchBox(name)
	case err != nil:
		return nil, fmt.Errorf("loading state for %q: %w", name, err)
	}

	return st, nil
}

// loadRunningBox resolves a box and requires it to be running. The error
// names the box's status and the command that starts it.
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

// existingBoxRequest builds the request for a provider call on a box that
// already exists: the box, the provider's configuration, and the box's public
// key.
//
// A provider checks the box's cloud resources against the key before acting
// on them -- box names are unique only per data directory, so another
// machine's box can share the name -- and refuses to change or expose them
// without it. The key is read best effort: a box whose key file is missing
// still gets a request, and the provider decides what it can do without it.
func existingBoxRequest(dataDir string, st *state.Box, cfg provider.Config) provider.Request {
	req := provider.Request{Box: st, Config: cfg}

	if pub, err := sshkey.ReadPublicKey(datadir.SSHDir(dataDir, st.Name)); err == nil {
		req.SSHPublicKey = pub
	}

	return req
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
