package cli

import (
	"fmt"
	"io"
	"log/slog"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/state"
)

func newLsCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List all codeboxes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLs(cmd, *dataDir, log)
		},
	}
}

func runLs(cmd *cobra.Command, dataDir string, log *slog.Logger) error {
	boxes, err := state.ListAll(dataDir, log)
	if err != nil {
		return fmt.Errorf("listing boxes: %w", err)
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
