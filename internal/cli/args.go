package cli

import (
	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/boxname"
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
