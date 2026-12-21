package cli

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/tailnet"
	"github.com/plombardi89/codebox/internal/terminal"
)

// The statuses ls gives a box the tailnet has that no provider here does:
// statusElsewhere once every provider configured here was asked, which is
// a box of another account, or another machine's podman box, and
// statusOnTailnet when some could not be.
const (
	statusElsewhere = "elsewhere"
	statusOnTailnet = "on the tailnet"
)

func newLsCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "List all codeboxes",
		Long: "List codeboxes: every box each provider configured on this machine has, as it\n" +
			"is now, and where it is on the tailnet.\n\n" +
			"A box on the tailnet that no provider here has is listed as \"elsewhere\": a box\n" +
			"of an account this machine has no credentials for, or another machine's podman\n" +
			"box. A provider that could not be asked is reported, and a box on the tailnet\n" +
			"it may have is listed as \"on the tailnet\".",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLs(cmd, reg, *dataDir, log)
		},
	}

	cmd.Flags().Bool("json", false, "emit JSON instead of a table")

	// Each provider reads its own flags, which name the account it lists.
	registerProviderFlags(cmd, reg)

	return cmd
}

// listedBox is a box as ls lists it.
type listedBox struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Status   string `json:"status"`
	Profile  string `json:"profile"`

	// Tailnet is whether the box's machine on the tailnet is "online" or
	// "offline", or "" if the tailnet has none; Host is where it is
	// reached, if it is online.
	Tailnet string `json:"tailnet"`
	Host    string `json:"host"`
}

func runLs(cmd *cobra.Command, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	boxes, failed, err := listProviders(cmd, reg)
	if err != nil {
		return err
	}

	for _, err := range failed {
		log.Warn("could not list boxes", "error", err)
	}

	st, tailnetErr := readTailnet(cmd.Context())
	if tailnetErr != nil {
		log.Warn("could not read the tailnet; hosts are unavailable", "error", tailnetErr)

		st = &tailnet.Status{}
	}

	listed := joinTailnet(boxes, st, len(failed) == 0)

	for _, dir := range legacyBoxDirs(dataDir) {
		log.Warn("an earlier version of codebox left " + dir + "; delete its box with that release, then remove the directory")
	}

	if boolFlag(cmd, "json") {
		return writeBoxJSON(cmd.OutOrStdout(), listed)
	}

	if len(listed) == 0 {
		// An incomplete search cannot establish that a name is free.
		if len(failed) != 0 || tailnetErr != nil {
			return nil
		}

		// Guidance goes to stderr so it never contaminates piped output.
		out := terminal.New(cmd.ErrOrStderr())
		_, err := fmt.Fprintf(out, "No boxes found. Create one with '%s'.\n", out.Bold("codebox up <name>"))

		return err
	}

	return writeBoxTable(cmd.OutOrStdout(), listed)
}

// listProviders asks every provider, at once, for its boxes, and returns
// them, and why each provider configured here that could not be asked was
// not.
func listProviders(cmd *cobra.Command, reg *provider.Registry) ([]*provider.Box, []error, error) {
	all := reg.All()

	type result struct {
		boxes []*provider.Box
		err   error
	}

	results := make([]result, len(all))

	var wg sync.WaitGroup

	for i, p := range all {
		cfg, err := p.ParseConfig(cmd.Flags())
		if err != nil {
			return nil, nil, err
		}

		wg.Go(func() { results[i].boxes, results[i].err = p.List(cmd.Context(), cfg) })
	}

	wg.Wait()

	var (
		boxes  []*provider.Box
		failed []error
	)

	for i, r := range results {
		switch {
		case errors.Is(r.err, provider.ErrNotConfigured):
		case r.err != nil:
			failed = append(failed, fmt.Errorf("%s: %w", providerName(all[i].Name()), r.err))
		default:
			boxes = append(boxes, r.boxes...)
		}
	}

	return boxes, failed, nil
}

// joinTailnet returns boxes as ls lists them, with where each is on the
// tailnet, st, and the boxes st has that none of boxes is, as
// statusElsewhere if every provider configured here listed its boxes, and
// otherwise statusOnTailnet. They are sorted by name, then provider.
//
// The machines of a name two providers have each have are either's, as far
// as the tailnet can tell: both are listed with them, and with no host.
func joinTailnet(boxes []*provider.Box, st *tailnet.Status, everyProviderListed bool) []listedBox {
	machines := st.Boxes(tailnet.Tag())
	out := make([]listedBox, 0, len(boxes))

	providers := make(map[string]int)
	for _, b := range boxes {
		providers[b.Name]++
	}

	for _, b := range boxes {
		lb := listedBox{Name: b.Name, Provider: b.Provider, Status: b.Status, Profile: b.Profile}
		lb.Tailnet, lb.Host = onTailnet(machines[b.Name])

		if providers[b.Name] > 1 {
			lb.Host = ""
		}

		out = append(out, lb)
	}

	for _, b := range boxes {
		delete(machines, b.Name)
	}

	elsewhere := statusOnTailnet
	if everyProviderListed {
		elsewhere = statusElsewhere
	}

	for name, peers := range machines {
		lb := listedBox{Name: name, Status: elsewhere}
		lb.Tailnet, lb.Host = onTailnet(peers)
		out = append(out, lb)
	}

	slices.SortFunc(out, func(a, b listedBox) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Provider, b.Provider))
	})

	return out
}

// onTailnet returns whether a box whose machines on the tailnet are peers is
// "online", "offline", or not on the tailnet, "", and where it is reached,
// if exactly one of them is online.
func onTailnet(peers []*tailnet.Peer) (state, host string) {
	var online []*tailnet.Peer

	for _, p := range peers {
		if p.Online {
			online = append(online, p)
		}
	}

	switch {
	case len(online) == 1:
		return "online", online[0].Address()
	case len(online) > 1:
		return "online", ""
	case len(peers) > 0:
		return "offline", ""
	default:
		return "", ""
	}
}

// legacyBoxDirs returns the directories an earlier codebox kept a box's state
// in, in dataDir: a directory with a box's name and a state.json.
func legacyBoxDirs(dataDir string) []string {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return nil
	}

	var out []string

	for _, e := range entries {
		if !e.IsDir() || boxname.Validate(e.Name()) != nil {
			continue
		}

		dir := filepath.Join(dataDir, e.Name())

		if _, err := os.Stat(filepath.Join(dir, "state.json")); err == nil {
			out = append(out, dir)
		}
	}

	return out
}

// writeBoxJSON emits the listing as machine-readable JSON.
//
// An empty listing is rendered as [] rather than null so consumers can iterate
// unconditionally.
func writeBoxJSON(out io.Writer, boxes []listedBox) error {
	if boxes == nil {
		boxes = []listedBox{}
	}

	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")

	return enc.Encode(boxes)
}

// Measure the plain cells before styling: tabwriter counts ANSI escapes as
// visible characters, shifting columns whenever a status changes color.
func writeBoxTable(w io.Writer, boxes []listedBox) error {
	type row [6]string

	rows := []row{{"NAME", "STATUS", "PROVIDER", "PROFILE", "TAILSCALE", "HOST"}}
	for _, b := range boxes {
		rows = append(rows, row{b.Name, b.Status, b.Provider, b.Profile, b.Tailnet, b.Host})
	}

	var widths [6]int

	for i, cells := range rows {
		for j, value := range cells {
			cell := terminal.Line(dash(value))
			rows[i][j] = cell
			widths[j] = max(widths[j], utf8.RuneCountInString(cell))
		}
	}

	out := terminal.New(w)

	for i, cells := range rows {
		var line strings.Builder

		for j, cell := range cells {
			switch {
			case i == 0 || j == 0:
				line.WriteString(out.Bold(cell))
			case cell == "-":
				line.WriteString(out.Dim(cell))
			case j == 1 || j == 4:
				line.WriteString(boxStatus(out, cell))
			default:
				line.WriteString(cell)
			}

			if j < len(cells)-1 {
				line.WriteString(strings.Repeat(" ", widths[j]-utf8.RuneCountInString(cell)+2))
			}
		}

		if _, err := fmt.Fprintln(out, line.String()); err != nil {
			return fmt.Errorf("writing box table: %w", err)
		}
	}

	return nil
}

func boxStatus(out *terminal.Output, status string) string {
	switch status {
	case provider.StatusUp, "online":
		return out.Success(status)
	case provider.StatusDown, "offline", statusElsewhere:
		return out.Dim(status)
	case provider.StatusConflict, provider.StatusFailed:
		return out.Failure(status)
	default:
		return out.Warning(status)
	}
}

// dash renders an empty field as "-" so columns stay unambiguous.
func dash(s string) string {
	if s == "" {
		return "-"
	}

	return s
}
