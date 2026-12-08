package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/statesync"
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

	if boolFlag(cmd, "refresh") {
		if err := refreshBoxes(cmd, reg, dataDir, boxes, log); err != nil {
			return err
		}
	}

	conflicts, err := statesync.Conflicts(dataDir)
	if err != nil {
		return fmt.Errorf("listing conflicts: %w", err)
	}

	if boolFlag(cmd, "json") {
		return errors.Join(writeBoxJSON(cmd.OutOrStdout(), boxes), reportConflicts(cmd.ErrOrStderr(), conflicts))
	}

	if len(boxes) == 0 {
		// Guidance goes to stderr so it never contaminates piped output.
		_, err := fmt.Fprintln(cmd.ErrOrStderr(), "No codeboxes found. Create one with 'codebox up <name>'.")

		return errors.Join(err, reportConflicts(cmd.ErrOrStderr(), conflicts))
	}

	return errors.Join(writeBoxTable(cmd.OutOrStdout(), boxes, conflicts), reportConflicts(cmd.ErrOrStderr(), conflicts))
}

// reportConflicts names the boxes and profiles blocked by a conflict, which
// a box deleted on one machine and changed on another may be without being
// listed.
func reportConflicts(w io.Writer, conflicts []statesync.Conflict) error {
	if len(conflicts) == 0 {
		return nil
	}

	names := make([]string, len(conflicts))
	for i, c := range conflicts {
		names[i] = conflictName(c)
	}

	_, err := fmt.Fprintf(w, "Blocked, changed differently on two machines: %s; 'codebox state status' shows "+
		"their versions.\n", strings.Join(names, ", "))

	return err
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

// writeBoxTable renders boxes as an aligned table, marking those conflicts
// block.
func writeBoxTable(out io.Writer, boxes []*state.Box, conflicts []statesync.Conflict) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)

	if _, err := fmt.Fprintln(w, "NAME\tSTATUS\tPROVIDER\tIMAGE\tPROFILE\tHOST\tSSH PORT"); err != nil {
		return fmt.Errorf("writing header: %w", err)
	}

	for _, b := range boxes {
		status := dash(b.Status)
		if slices.ContainsFunc(conflicts, func(c statesync.Conflict) bool { return c.Kind == "box" && c.Name == b.Name }) {
			status += " (blocked)"
		}

		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			dash(b.Name),
			status,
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

// dash renders an empty field as "-" so columns stay unambiguous.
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
// learns, such as a box deleted from the cloud console or a changed public
// IP.
//
// A provider error, including a refusal to act on the box's resources, is
// reported and the box marked unknown rather than failing the whole listing,
// since one unreachable cloud should not hide the rest.
func refreshBoxes(cmd *cobra.Command, reg *provider.Registry, dataDir string, boxes []*state.Box, log *slog.Logger) error {
	for i, box := range boxes {
		if err := cmd.Context().Err(); err != nil {
			return err
		}

		if box.Status == state.StatusDeleted {
			continue
		}

		// Which version of a blocked box is right is not for a refresh to
		// decide: one there would only add a third.
		if blocked, err := statesync.Blocked(dataDir, box.Name); err != nil || blocked {
			continue
		}

		refreshed, err := refreshBox(cmd, reg, dataDir, box.Name, log)

		switch {
		case errors.Is(err, state.ErrLocked):
			box.Status = statusBusy

		// Blocked since the listing was read.
		case errors.Is(err, errBlocked):

		// Its provider can look it up only there; what was recorded stands.
		case errors.Is(err, provider.ErrOtherMachine):
			log.Debug("not refreshing a box that runs on another machine", "name", box.Name, "error", err)

		case err != nil:
			log.Warn("cannot refresh box; its status is unknown", "name", box.Name,
				"error", explainRefusal(box.Name, err))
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
// The box is loaded again once the lock is held, so the save cannot overwrite
// what a concurrent 'down' or 'up' wrote after the listing was read. A box
// another command is working on is skipped and shown busy.
//
// A box found as recorded is not saved, and one found changed keeps the time
// it was last updated: a refresh records what changed, not when it looked.
// Otherwise every refresh would be a change to share, and two machines
// refreshing a box at once would block it, each with a version of its own.
func refreshBox(cmd *cobra.Command, reg *provider.Registry, dataDir, name string, log *slog.Logger) (*state.Box, error) {
	release, err := lockBoxToChange(dataDir, name, log)
	if err != nil {
		return nil, err
	}

	defer release()

	stateFile := state.Path(datadir.BoxDir(dataDir, name))

	st, err := state.LoadBox(dataDir, name)
	if err != nil {
		return nil, err
	}

	p, cfg, err := boxProvider(cmd, reg, st)
	if err != nil {
		return nil, err
	}

	req, err := existingBoxRequest(dataDir, st, cfg)
	if err != nil {
		return nil, err
	}

	recorded, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}

	if err := p.Status(cmd.Context(), req); err != nil {
		return nil, err
	}

	var was state.Box
	if err := json.Unmarshal(recorded, &was); err != nil {
		return nil, err
	}

	st.UpdatedAt = was.UpdatedAt

	if found, err := json.Marshal(st); err == nil && bytes.Equal(found, recorded) {
		return st, nil
	}

	if err := state.Save(stateFile, st, log); err != nil {
		log.Warn("could not persist refreshed state", "name", name, "error", err)
	}

	return st, nil
}
