package cli

import (
	"fmt"
	"io"
	"log/slog"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

func newLsCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "List all codeboxes",
		Long: "List codeboxes and their last known state.\n\n" +
			"State is read from the local data directory, so it can be stale if a box was\n" +
			"changed from the cloud console. Pass --refresh to query each provider.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLs(cmd, reg, *dataDir, log)
		},
	}

	cmd.Flags().Bool("refresh", false, "query each provider for live status instead of using cached state")

	// --refresh calls into each provider, which reads its own flags.
	for _, p := range reg.All() {
		p.RegisterFlags(cmd.Flags())
	}

	return cmd
}

func runLs(cmd *cobra.Command, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	boxes, err := state.ListAll(dataDir, log)
	if err != nil {
		return fmt.Errorf("listing boxes: %w", err)
	}

	refresh, err := getBoolFlag(cmd, "refresh")
	if err != nil {
		return err
	}

	if refresh {
		refreshBoxes(cmd, reg, dataDir, boxes, log)
	}

	if len(boxes) == 0 {
		// Guidance goes to stderr so it never contaminates piped output.
		_, err := fmt.Fprintln(cmd.ErrOrStderr(), "No codeboxes found. Create one with 'codebox up <name>'.")
		return err
	}

	return writeBoxTable(cmd.OutOrStdout(), boxes)
}

// writeBoxTable renders boxes as an aligned table.
func writeBoxTable(out io.Writer, boxes []*state.Box) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)

	if _, err := fmt.Fprintln(w, "NAME\tSTATUS\tPROVIDER\tIMAGE\tPROFILE\tIP\tSSH PORT"); err != nil {
		return fmt.Errorf("writing header: %w", err)
	}

	for _, b := range boxes {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			dash(b.Name),
			dash(b.Status),
			dash(b.Provider),
			dash(b.Image),
			dash(b.Profile),
			dash(b.IP),
			port(b.SSHPort),
		); err != nil {
			return fmt.Errorf("writing row: %w", err)
		}
	}

	return w.Flush()
}

// dash renders an empty field as "-" so columns stay unambiguous. Previously
// only Profile did this, leaving blank gaps for stopped boxes with no IP.
func dash(s string) string {
	if s == "" {
		return "-"
	}

	return s
}

// port renders an unset port as "-" rather than a misleading 0.
func port(p int) string {
	if p == 0 {
		return "-"
	}

	return fmt.Sprintf("%d", p)
}

// refreshBoxes queries each provider for live status and persists what it
// learns.
//
// Provider.Status was implemented by both providers but called from nowhere,
// so ls reported cached state indefinitely: a box deleted from the cloud
// console still showed as "up", and a changed public IP was never noticed.
//
// A provider error is reported and the box marked unknown rather than failing
// the whole listing, since one unreachable cloud should not hide the rest.
func refreshBoxes(cmd *cobra.Command, reg *provider.Registry, dataDir string, boxes []*state.Box, log *slog.Logger) {
	for _, box := range boxes {
		p, err := reg.Get(box.Provider)
		if err != nil {
			log.Warn("cannot refresh box", "name", box.Name, "error", err)
			box.Status = state.StatusUnknown

			continue
		}

		cfg, err := p.ParseConfig(cmd.Flags())
		if err != nil {
			log.Warn("cannot refresh box", "name", box.Name, "error", err)
			box.Status = state.StatusUnknown

			continue
		}

		updated, err := p.Status(cmd.Context(), provider.Request{Box: box, Config: cfg})
		if err != nil {
			log.Warn("cannot refresh box", "name", box.Name, "error", err)
			box.Status = state.StatusUnknown

			continue
		}

		stateFile := state.Path(datadir.BoxDir(dataDir, box.Name))
		if err := state.Save(stateFile, updated, log); err != nil {
			log.Warn("could not persist refreshed state", "name", box.Name, "error", err)
		}
	}
}
