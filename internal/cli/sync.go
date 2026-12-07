package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

func newSyncCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Discover existing codeboxes and adopt them on this machine",
		Long: "Find codeboxes that already exist in the cloud and reconstruct their local\n" +
			"state, including SSH keys, so they can be used from this machine.\n\n" +
			"Only providers that can enumerate a user's boxes support this. Azure does so\n" +
			"using resource group tags and Key Vault; Hetzner has no equivalent.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSync(cmd, reg, *dataDir, log)
		},
	}

	cmd.Flags().String("provider", "", "provider to discover from (defaults to every provider that supports it)")

	registerProviderFlags(cmd, reg)

	return cmd
}

func runSync(cmd *cobra.Command, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	discoverers, err := selectDiscoverers(reg, stringFlag(cmd, "provider"))
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()

	var (
		synced, skipped int
		failures        []error
	)

	for _, d := range discoverers {
		cfg, err := d.ParseConfig(cmd.Flags())
		if err != nil {
			return err
		}

		if _, err := fmt.Fprintf(out, "Discovering %s codeboxes...\n", d.Name()); err != nil {
			return err
		}

		// Discovery may fail for some boxes and still return the others.
		found, err := d.Discover(cmd.Context(), cfg)
		if err != nil {
			failures = append(failures, splitJoined(d.Name(), err)...)
		}

		for _, f := range found {
			adopted, err := adoptBox(dataDir, f, log)
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", f.Box.Name, err))

				if _, err := fmt.Fprintf(out, "  %s: failed\n", f.Box.Name); err != nil {
					return err
				}

				continue
			}

			if !adopted {
				if _, err := fmt.Fprintf(out, "  %s: already local, skipped\n", f.Box.Name); err != nil {
					return err
				}

				skipped++

				continue
			}

			detail := f.Box.Status
			if f.Box.IP != "" {
				detail += ", " + f.Box.IP
			}

			if _, err := fmt.Fprintf(out, "  %s: synced (%s)\n", f.Box.Name, detail); err != nil {
				return err
			}

			synced++
		}
	}

	if _, err := fmt.Fprintf(out, "Done. Synced %d new box(es), %d already local, %d failed.\n",
		synced, skipped, len(failures)); err != nil {
		return err
	}

	// Any failure fails the command, so a script can detect it.
	if len(failures) > 0 {
		return fmt.Errorf("sync had %d failure(s): %w", len(failures), errors.Join(failures...))
	}

	return nil
}

// adoptBox writes a discovered box's state and SSH keys, unless the box
// already exists locally. It reports whether the box was adopted.
//
// The check happens under the box's lock, before anything is written: a
// local box of the same name -- a Hetzner box, say, whose key exists nowhere
// else -- must never lose its private key.
func adoptBox(dataDir string, f provider.DiscoveredBox, log *slog.Logger) (bool, error) {
	name := f.Box.Name

	release, err := lockBox(dataDir, name, log)
	if err != nil {
		return false, err
	}

	defer release()

	stateFile := state.Path(datadir.BoxDir(dataDir, name))

	switch _, err := os.Stat(stateFile); {
	case err == nil:
		return false, nil
	case !errors.Is(err, fs.ErrNotExist):
		return false, fmt.Errorf("checking for local state: %w", err)
	}

	privateKey := []byte(f.PrivateKey.Reveal())

	publicKey, err := sshkey.DerivePublicKey(privateKey)
	if err != nil {
		return false, fmt.Errorf("deriving public key: %w", err)
	}

	// The key pair is what identifies the box's cloud resources; adopted
	// with any other, the box's every command would refuse them.
	keyID, err := provider.KeyID(string(publicKey))
	if err != nil {
		return false, fmt.Errorf("deriving the key ID: %w", err)
	}

	if keyID != f.KeyID {
		return false, fmt.Errorf("the box's escrowed SSH key has the key ID %s, but its cloud resources are marked "+
			"with %q; not adopting it", keyID, f.KeyID)
	}

	if err := datadir.EnsureBoxDir(dataDir, name); err != nil {
		return false, fmt.Errorf("creating box directory: %w", err)
	}

	if err := sshkey.WriteKeyPair(datadir.SSHDir(dataDir, name), privateKey, publicKey); err != nil {
		if errors.Is(err, sshkey.ErrKeyExists) {
			return false, fmt.Errorf("the box directory holds a different SSH key but no state; "+
				"not replacing it (move %s aside to adopt the box): %w", datadir.BoxDir(dataDir, name), err)
		}

		return false, fmt.Errorf("writing SSH keys: %w", err)
	}

	if err := state.Save(stateFile, f.Box, log); err != nil {
		return false, fmt.Errorf("saving state: %w", err)
	}

	return true, nil
}

// splitJoined returns the individual errors in err, each prefixed with
// prefix, so that a provider's per-box failures are counted one by one.
func splitJoined(prefix string, err error) []error {
	var errs []error

	if joined, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // Inspecting the join itself, not a wrapped error.
		errs = joined.Unwrap()
	} else {
		errs = []error{err}
	}

	out := make([]error, 0, len(errs))
	for _, e := range errs {
		out = append(out, fmt.Errorf("%s: %w", prefix, e))
	}

	return out
}

// discoverer is a provider that can enumerate boxes.
type discoverer struct {
	provider.Provider
	provider.Discoverer
}

// selectDiscoverers returns the providers to discover from, honouring an
// explicit --provider selection.
func selectDiscoverers(reg *provider.Registry, only string) ([]discoverer, error) {
	if only != "" {
		p, err := reg.Get(only)
		if err != nil {
			return nil, err
		}

		d, ok := p.(provider.Discoverer)
		if !ok {
			return nil, fmt.Errorf("provider %q does not support discovery", only)
		}

		return []discoverer{{p, d}}, nil
	}

	var out []discoverer

	for _, p := range reg.All() {
		if d, ok := p.(provider.Discoverer); ok {
			out = append(out, discoverer{p, d})
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("no registered provider supports discovery")
	}

	return out, nil
}
