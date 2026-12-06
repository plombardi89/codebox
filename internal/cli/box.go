package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"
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
	st, err := state.LoadBox(dataDir, name)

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

// boxKey returns the public key of a box's key pair, and the key ID that
// marks the box's cloud resources as the box's (see provider.KeyID).
//
// The key is read from the box's public key file or, if that is missing or
// unreadable, derived from its private key: a box is identified by its key
// pair, not by the file that happens to hold half of it.
func boxKey(dataDir, name string) (pub, keyID string, err error) {
	sshDir := datadir.SSHDir(dataDir, name)

	pub, pubErr := sshkey.ReadPublicKey(sshDir)
	if pubErr == nil {
		if keyID, pubErr = provider.KeyID(pub); pubErr == nil {
			return pub, keyID, nil
		}
	}

	privPEM, err := os.ReadFile(sshkey.PrivateKeyPath(sshDir))
	if err == nil {
		var derived []byte

		if derived, err = sshkey.DerivePublicKey(privPEM); err == nil {
			pub = strings.TrimSpace(string(derived))
			keyID, err = provider.KeyID(pub)
		}
	}

	if err != nil {
		return "", "", fmt.Errorf("box %q has no usable key pair in %s (public key: %w; private key: %w)",
			name, sshDir, pubErr, err)
	}

	return pub, keyID, nil
}

// existingBoxRequest builds the request for a provider call on a box that
// already exists: the box, the provider's configuration, and the box's key.
//
// A provider checks the box's cloud resources against the key before acting
// on them -- box names are unique only per data directory, so another
// machine's box can share the name -- and refuses to touch them without it.
// So a box whose key pair cannot be read is refused here, before anything is
// asked of the provider.
func existingBoxRequest(dataDir string, st *state.Box, cfg provider.Config) (provider.Request, error) {
	pub, keyID, err := boxKey(dataDir, st.Name)
	if err != nil {
		return provider.Request{}, fmt.Errorf("%w; codebox tells the box's cloud resources from any others by its "+
			"key pair, and will not act on them without it. If the key pair is lost, 'codebox rm %s --forget' "+
			"drops the box's local record, and its cloud resources must be removed by hand", err, st.Name)
	}

	return provider.Request{Box: st, Config: cfg, SSHPublicKey: pub, KeyID: keyID}, nil
}

// explainRefusal adds to a provider's refusal to act on a box's cloud
// resources why it refused and what the user can do about it. Every command
// that acts on a box's resources reports one this way.
func explainRefusal(name string, err error) error {
	switch {
	case errors.Is(err, provider.ErrNotOwned):
		return fmt.Errorf("%w; codebox acts only on cloud resources marked as the box's own, so it has left them "+
			"alone. If this box's resources were deleted and their names taken since, "+
			"'codebox rm %s --forget' drops its stale local record", err, name)

	case errors.Is(err, provider.ErrNothingFound):
		return fmt.Errorf("%w; the provider's credentials may be for another account than the box's, and if so, "+
			"use the box's. If its resources really are gone, 'codebox up %s --recreate' creates the box afresh, "+
			"or 'codebox rm %s --forget' drops its local record", err, name, name)
	}

	return err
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
