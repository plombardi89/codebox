package cli

import (
	"encoding/json"
	"errors"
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
	cmd.Flags().Bool("json", false, "emit JSON instead of a table")

	// --refresh calls into each provider, which reads its own flags.
	registerProviderFlags(cmd, reg)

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
		if err := refreshBoxes(cmd, reg, dataDir, boxes, log); err != nil {
			return err
		}
	}

	asJSON, err := getBoolFlag(cmd, "json")
	if err != nil {
		return err
	}

	if asJSON {
		return writeBoxJSON(cmd.OutOrStdout(), boxes)
	}

	if len(boxes) == 0 {
		// Guidance goes to stderr so it never contaminates piped output.
		_, err := fmt.Fprintln(cmd.ErrOrStderr(), "No codeboxes found. Create one with 'codebox up <name>'.")

		return err
	}

	return writeBoxTable(cmd.OutOrStdout(), boxes)
}

// writeBoxJSON emits the listing as machine-readable JSON.
//
// An empty listing is rendered as [] rather than null so consumers can iterate
// unconditionally.
func writeBoxJSON(out io.Writer, boxes []*state.Box) error {
	if boxes == nil {
		boxes = []*state.Box{}
	}

	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")

	return enc.Encode(boxes)
}

// writeBoxTable renders boxes as an aligned table.
func writeBoxTable(out io.Writer, boxes []*state.Box) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)

	if _, err := fmt.Fprintln(w, "NAME\tSTATUS\tPROVIDER\tIMAGE\tPROFILE\tHOST\tSSH PORT"); err != nil {
		return fmt.Errorf("writing header: %w", err)
	}

	for _, b := range boxes {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			dash(b.Name),
			dash(b.Status),
			dash(b.Provider),
			dash(b.Image),
			dash(b.Profile),
			dash(b.Host()),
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

// statusBusy is shown for a box another codebox command is working on.
const statusBusy = "busy"

// refreshBoxes queries each provider for live status and persists what it
// learns.
//
// Provider.Status was implemented by both providers but called from nowhere,
// so ls reported cached state indefinitely: a box deleted from the cloud
// console still showed as "up", and a changed public IP was never noticed.
//
// A provider error is reported and the box marked unknown rather than failing
// the whole listing, since one unreachable cloud should not hide the rest.
func refreshBoxes(cmd *cobra.Command, reg *provider.Registry, dataDir string, boxes []*state.Box, log *slog.Logger) error {
	for i, box := range boxes {
		if err := cmd.Context().Err(); err != nil {
			return err
		}

		if box.Status == state.StatusDeleted {
			continue
		}

		refreshed, err := refreshBox(cmd, reg, dataDir, box.Name, log)

		switch {
		case errors.Is(err, state.ErrLocked):
			box.Status = statusBusy
		case err != nil:
			log.Warn("cannot refresh box", "name", box.Name, "error", err)
			box.Status = state.StatusUnknown
		default:
			boxes[i] = refreshed
		}
	}

	return nil
}

// refreshBox queries a box's provider and saves the result, under the box's
// lock.
//
// The box is loaded again once the lock is held. Saving the copy read when
// the listing started -- with no lock at all -- could overwrite what a
// concurrent 'down' or 'up' had just written: 'ls' read "up", 'down' saved
// "down", and 'ls' then saved "up" again from a status fetched before the
// power-off. A box another command is working on is skipped and shown busy.
func refreshBox(cmd *cobra.Command, reg *provider.Registry, dataDir, name string, log *slog.Logger) (*state.Box, error) {
	unlock, err := state.LockBox(dataDir, name)
	if err != nil {
		return nil, err
	}

	defer func() {
		if err := unlock(); err != nil {
			log.Warn("releasing box lock", "error", err)
		}
	}()

	stateFile := state.Path(datadir.BoxDir(dataDir, name))

	st, err := state.Load(stateFile)
	if err != nil {
		return nil, err
	}

	p, err := reg.Get(st.Provider)
	if err != nil {
		return nil, err
	}

	cfg, err := p.ParseConfig(cmd.Flags())
	if err != nil {
		return nil, err
	}

	if err := p.Status(cmd.Context(), provider.Request{Box: st, Config: cfg}); err != nil {
		return nil, err
	}

	if err := state.Save(stateFile, st, log); err != nil {
		log.Warn("could not persist refreshed state", "name", name, "error", err)
	}

	return st, nil
}
