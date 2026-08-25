package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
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

	// Providers contribute their own flags, so this command needs no
	// knowledge of any particular cloud.
	for _, p := range reg.All() {
		p.RegisterFlags(cmd.Flags())
	}

	return cmd
}

func runSync(cmd *cobra.Command, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	only, err := getFlag(cmd, "provider")
	if err != nil {
		return err
	}

	discoverers, err := selectDiscoverers(reg, only)
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()

	var (
		synced, skipped int
		failures        []error
	)

	for _, p := range discoverers {
		d, ok := p.(provider.Discoverer)
		if !ok {
			continue
		}

		cfg, err := p.ParseConfig(cmd.Flags())
		if err != nil {
			return err
		}

		if _, err := fmt.Fprintf(out, "Discovering %s codeboxes...\n", p.Name()); err != nil {
			return err
		}

		boxes, err := d.Discover(cmd.Context(), cfg, dataDir)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", p.Name(), err))
			continue
		}

		for _, box := range boxes {
			stateFile := state.Path(datadir.BoxDir(dataDir, box.Name))

			// Never overwrite local state: it may hold newer information, and
			// the local SSH key must not be replaced behind the user's back.
			if _, err := os.Stat(stateFile); err == nil {
				if _, err := fmt.Fprintf(out, "  %s: already local, skipped\n", box.Name); err != nil {
					return err
				}

				skipped++

				continue
			}

			if err := state.Save(stateFile, box, log); err != nil {
				failures = append(failures, fmt.Errorf("%s: saving state: %w", box.Name, err))
				continue
			}

			detail := box.Status
			if box.IP != "" {
				detail += ", " + box.IP
			}

			if _, err := fmt.Fprintf(out, "  %s: synced (%s)\n", box.Name, detail); err != nil {
				return err
			}

			synced++
		}
	}

	if _, err := fmt.Fprintf(out, "Done. Synced %d new box(es), %d already local, %d failed.\n",
		synced, skipped, len(failures)); err != nil {
		return err
	}

	// Per-box failures were previously printed and forgotten, so the command
	// exited 0 even when every box failed and no script could detect it.
	if len(failures) > 0 {
		return fmt.Errorf("%d provider(s) reported errors: %w", len(failures), errors.Join(failures...))
	}

	return nil
}

// selectDiscoverers returns the providers to discover from, honouring an
// explicit --provider selection.
func selectDiscoverers(reg *provider.Registry, only string) ([]provider.Provider, error) {
	if only != "" {
		p, err := reg.Get(only)
		if err != nil {
			return nil, err
		}

		if _, ok := p.(provider.Discoverer); !ok {
			return nil, fmt.Errorf("provider %q does not support discovery", only)
		}

		return []provider.Provider{p}, nil
	}

	var out []provider.Provider

	for _, p := range reg.All() {
		if _, ok := p.(provider.Discoverer); ok {
			out = append(out, p)
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("no registered provider supports discovery")
	}

	return out, nil
}
