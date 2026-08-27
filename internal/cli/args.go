package cli

import (
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// withBoxName wraps a cobra positional-argument validator so that args[0],
// when present, is also validated as a legal box name.
//
// Validation is attached to Args rather than performed inside RunE so that an
// invalid name is rejected before any command logic runs. That matters because
// the name reaches os.RemoveAll, a root-level cloud-init shell command, and the
// user's SSH configuration; see the boxname package for the full list.
func withBoxName(next cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if next != nil {
			if err := next(cmd, args); err != nil {
				return err
			}
		}

		if len(args) == 0 {
			return nil
		}

		return boxname.Validate(args[0])
	}
}

// completeBoxNames returns a cobra completion function that suggests existing
// box names.
//
// Nearly every command takes a box name and none offered completion, even
// though the full list is trivially available from the data directory.
func completeBoxNames(dataDir *string, log *slog.Logger) func(
	*cobra.Command, []string, string,
) ([]string, cobra.ShellCompDirective) {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		// Only the first positional argument is a box name.
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		boxes, err := state.ListAll(*dataDir, log)
		if err != nil {
			return nil, cobra.ShellCompDirectiveError
		}

		names := make([]string, 0, len(boxes))

		for _, b := range boxes {
			if strings.HasPrefix(b.Name, toComplete) {
				// The status is shown as a completion description, which
				// shells such as zsh and fish display alongside the value.
				names = append(names, b.Name+"\t"+b.Status)
			}
		}

		return names, cobra.ShellCompDirectiveNoFileComp
	}
}

// completeProviderNames suggests registered provider names for --provider.
func completeProviderNames(reg *provider.Registry) func(
	*cobra.Command, []string, string,
) ([]string, cobra.ShellCompDirective) {
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		var out []string

		for _, name := range reg.Names() {
			if strings.HasPrefix(name, toComplete) {
				out = append(out, name)
			}
		}

		return out, cobra.ShellCompDirectiveNoFileComp
	}
}
