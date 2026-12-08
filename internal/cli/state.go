package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/statesync"
)

func newStateCmd(dataDir *string, offline *bool, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "state",
		Short: "Share the state of boxes with other machines, through a git repository",
		Long: "Share the state of this data directory's boxes with other machines, through a\n" +
			"private git repository: each box's state, public key and pinned host key, and\n" +
			"the profiles. A box's private key never leaves the machine that created it.\n\n" +
			"Once it is shared, every command brings the state up to date from the\n" +
			"repository before it runs, and sends what it changed after. A box changed\n" +
			"differently on two machines is blocked until one version is chosen with\n" +
			"'codebox state resolve'; the other boxes go on syncing.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	cmd.AddCommand(
		newStateInitCmd(dataDir, log),
		newStateStatusCmd(dataDir, log),
		newStateResolveCmd(dataDir, offline, log),
	)

	return cmd
}

func newStateInitCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:   "init <url>",
		Short: "Share this data directory's state through a git repository",
		Long: "Share this data directory's state through the git repository at <url>, which\n" +
			"must be private, and reachable by git without a prompt: an SSH URL with its key\n" +
			"in ssh-agent, say.\n\n" +
			"An empty repository is published to, with this data directory's boxes and\n" +
			"profiles. One that has codebox's state already is joined: only by a data\n" +
			"directory with no boxes of its own, whose profiles are kept, and shared.\n\n" +
			"Upgrade codebox on every machine first: one that predates sharing state does\n" +
			"not sync it.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runStateInit(cmd, args[0], *dataDir, log)
		},
	}
}

func runStateInit(cmd *cobra.Command, url, dataDir string, log *slog.Logger) error {
	j, err := statesync.Init(cmd.Context(), dataDir, url, syncOptions(cmd, dataDir, log))
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	boxes := "no boxes yet"

	if len(j.Boxes) > 0 {
		boxes = fmt.Sprintf("%d %s (%s)", len(j.Boxes), plural(len(j.Boxes), "box", "boxes"), strings.Join(j.Boxes, ", "))
	}

	if j.Published {
		_, err = fmt.Fprintf(out, "Published this data directory's state to %s: %s.\n", url, boxes)
	} else {
		_, err = fmt.Fprintf(out, "Joined the state shared through %s: %s.\n", url, boxes)

		if err == nil && len(j.Boxes) > 0 {
			_, err = fmt.Fprintln(out, "Their private keys stay on the machines that created them: a box reached "+
				"with Tailscale SSH is reached from here all the same, and any other only from there.")
		}
	}

	if err != nil {
		return err
	}

	_, err = fmt.Fprintln(out, "Every codebox command now brings the state up to date from it first, and sends "+
		"what it changed after.")

	return err
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}

	return many
}

func newStateStatusCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show how the shared state stands, and what is blocked",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runStateStatus(cmd, *dataDir, log)
		},
	}
}

func runStateStatus(cmd *cobra.Command, dataDir string, log *slog.Logger) error {
	out := cmd.OutOrStdout()

	r, err := statesync.Open(cmd.Context(), dataDir, syncOptions(cmd, dataDir, log))
	if err != nil {
		return err
	}

	if r == nil {
		_, err := fmt.Fprintln(out, "This data directory's state is not shared; 'codebox state init <url>' shares it "+
			"through a git repository.")

		return err
	}

	st := r.Status(cmd.Context())

	var b strings.Builder

	fmt.Fprintf(&b, "State shared through %s, on branch %s.\n", dash(st.Remote), st.Branch)

	if st.FetchErr != nil {
		fmt.Fprintf(&b, "The repository cannot be reached (%v); as of when it last was:\n", st.FetchErr)
	}

	switch {
	case st.Ahead > 0 && st.Behind > 0:
		fmt.Fprintf(&b, "This machine has %d changes to send, and the repository %d to take.\n", st.Ahead, st.Behind)
	case st.Ahead > 0:
		fmt.Fprintf(&b, "This machine has %d changes to send; the next command sends them.\n", st.Ahead)
	case st.Behind > 0:
		fmt.Fprintf(&b, "The repository has %d changes to take; the next command takes them.\n", st.Behind)
	default:
		b.WriteString("Up to date.\n")
	}

	if len(st.Uncommitted) > 0 {
		fmt.Fprintf(&b, "Changed here, and not yet committed: %s.\n", strings.Join(st.Uncommitted, ", "))
	}

	if st.Interrupted {
		b.WriteString("A command was cut short bringing the state up to date; the next one finishes it.\n")
	}

	if st.ConflictsErr != nil {
		fmt.Fprintf(&b, "What is blocked could not all be read: %v\n", st.ConflictsErr)
	}

	if _, err := io.WriteString(out, b.String()); err != nil {
		return err
	}

	for _, c := range st.Conflicts {
		if err := describeConflict(out, c); err != nil {
			return err
		}
	}

	return nil
}

// conflictName returns what 'state resolve' calls the box or profile c
// blocks.
func conflictName(c statesync.Conflict) string {
	if c.Kind == "profile" {
		return "profile:" + c.Name
	}

	return c.Name
}

// describeConflict lists the versions of what c blocks, and how to choose
// one.
func describeConflict(w io.Writer, c statesync.Conflict) error {
	var b strings.Builder

	fmt.Fprintf(&b, "\n%s %s is blocked: it was changed differently on two machines.\n", c.Kind, c.Name)
	b.WriteString("  current, the version its files hold:\n")
	writeVersion(&b, c.Kind, c.Current, len(c.Current) == 0)

	for _, cand := range c.Candidates {
		fmt.Fprintf(&b, "  %s, set aside by %s at %s:\n", cand.ID, plain(cand.Host), plain(cand.SavedAt))
		writeVersion(&b, c.Kind, cand.Files, cand.Deleted)
	}

	fmt.Fprintf(&b, "Keep one with 'codebox state resolve %s <version>', the version being 'current' or the ID "+
		"of one set aside.\n", conflictName(c))

	_, err := io.WriteString(w, b.String())

	return err
}

// writeVersion writes what tells a version of a box or profile from the
// others: a box's status, VM and cloud resources, or a profile's contents.
func writeVersion(b *strings.Builder, kind string, files map[string]string, deleted bool) {
	if deleted {
		b.WriteString("    deleted\n")

		return
	}

	lines := statesync.Summary(files)
	if kind == "profile" {
		for _, p := range slices.Sorted(maps.Keys(files)) {
			lines = append(lines, strings.Split(strings.TrimRight(files[p], "\n"), "\n")...)
		}
	}

	if len(lines) == 0 {
		lines = []string{"files: " + strings.Join(slices.Sorted(maps.Keys(files)), ", ")}
	}

	for _, line := range lines {
		fmt.Fprintf(b, "    %s\n", plain(line))
	}
}

// plain returns text from the shared state, which another machine wrote,
// with its control characters as escapes, so that it cannot act on the
// terminal.
func plain(text string) string {
	return string(neutralize([]byte(text)))
}

func newStateResolveCmd(dataDir *string, offline *bool, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "resolve <box | profile:PROFILE> <version>",
		Short: "Unblock a box or profile changed differently on two machines",
		Long: "Unblock a box, or a profile, given as profile:PROFILE, changed differently on\n" +
			"two machines, keeping one of its versions: 'current', the one its files hold,\n" +
			"or one set aside, by the ID 'codebox state status' shows. The others are\n" +
			"discarded on every machine.\n\n" +
			"Cloud resources recorded only in a discarded version of a box are no longer\n" +
			"tracked by codebox: remove them by hand, if they exist. It asks for\n" +
			"confirmation, listing them; pass --yes in scripts.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runStateResolve(cmd, args[0], args[1], *dataDir, *offline, log)
		},
	}

	addConfirmFlag(cmd)

	return cmd
}

func runStateResolve(cmd *cobra.Command, what, keep, dataDir string, offline bool, log *slog.Logger) error {
	r, err := statesync.Open(cmd.Context(), dataDir, syncOptions(cmd, dataDir, log))
	if err != nil {
		return err
	}

	if r == nil {
		return errors.New("this data directory's state is not shared, so nothing is blocked")
	}

	return r.Resolve(cmd.Context(), what, keep, offline, func(res statesync.Resolution) (bool, error) {
		if err := describeResolution(cmd.ErrOrStderr(), res); err != nil {
			return false, err
		}

		return confirm(cmd, fmt.Sprintf("Keep %s of %s %s, and discard the rest on every machine?",
			res.Keep, res.Conflict.Kind, res.Conflict.Name))
	})
}

// describeResolution lists what is kept, and what is discarded.
func describeResolution(w io.Writer, res statesync.Resolution) error {
	c := res.Conflict

	var kept, discarded strings.Builder

	if res.Keep == "current" {
		writeVersion(&kept, c.Kind, c.Current, len(c.Current) == 0)
	} else {
		discarded.WriteString("  current:\n")
		writeVersion(&discarded, c.Kind, c.Current, len(c.Current) == 0)
	}

	for _, cand := range c.Candidates {
		if cand.ID == res.Keep {
			writeVersion(&kept, c.Kind, cand.Files, cand.Deleted)

			continue
		}

		fmt.Fprintf(&discarded, "  %s, set aside by %s at %s:\n", cand.ID, plain(cand.Host), plain(cand.SavedAt))
		writeVersion(&discarded, c.Kind, cand.Files, cand.Deleted)
	}

	text := fmt.Sprintf("Keeping %s of %s %s:\n%sDiscarding:\n%s", res.Keep, c.Kind, c.Name, kept.String(),
		discarded.String())

	if c.Kind == "box" {
		text += "Cloud resources recorded only in what is discarded are no longer tracked by codebox; remove them " +
			"by hand, if they exist.\n"
	}

	_, err := io.WriteString(w, text)

	return err
}
