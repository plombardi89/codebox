package cli

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/config"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// withBoxName wraps a cobra positional-argument validator so that args[0],
// when present, is also validated as a legal box name.
//
// Validation is attached to Args rather than performed inside RunE so that an
// invalid name is rejected before any command logic runs. That matters because
// the name reaches cloud resource names and labels, a root-level cloud-init
// shell command, and the user's SSH configuration; see the boxname package
// for the full list.
func withBoxName(next cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if next != nil {
			if err := next(cmd, args); err != nil {
				summary := "Unexpected arguments."
				if len(args) == 0 {
					summary = "A box name is required."
				} else if len(args) == 1 {
					summary = "Missing a required argument after the box name."
				}

				return explain(err, summary, "Usage: "+cmd.UseLine())
			}
		}

		if len(args) == 0 {
			return nil
		}

		return boxname.Validate(args[0])
	}
}

// completeBoxNames returns a cobra completion function that suggests the
// names of the boxes on the tailnet: the machines with the box tag and a
// box's hostname. The tailnet is read locally, and quickly, where asking
// every provider would not be; a failure suggests nothing.
func completeBoxNames(log *slog.Logger) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		// Only the first positional argument is a box name.
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		ctx, cancel := context.WithTimeout(cmd.Context(), completionTimeout)
		defer cancel()

		st, err := readTailnet(ctx)
		if err != nil {
			log.Debug("reading the tailnet to complete a box name", "error", err)

			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		f, err := config.LoadTailnets(cmd.Flag("data-dir").Value.String())
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		active := f.TailnetForDomain(st.Domain)
		if (len(f.Tailnets) > 0 && active == "") || (cmd.Flags().Changed("tailnet") && stringFlag(cmd, "tailnet") != active) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		boxes := st.Boxes(configuredTag(f.Tailnets[active]["tag"]))

		var names []string

		for _, name := range slices.Sorted(maps.Keys(boxes)) {
			if !strings.HasPrefix(name, toComplete) {
				continue
			}

			// Whether it is online is shown as a completion description,
			// which shells such as zsh and fish display alongside the value.
			status := "offline"
			if slices.ContainsFunc(boxes[name], func(p *tailnet.Peer) bool { return p.Online }) {
				status = "online"
			}

			names = append(names, name+"\t"+status)
		}

		return names, cobra.ShellCompDirectiveNoFileComp
	}
}

func addTailnetFlag(cmd *cobra.Command) {
	cmd.Flags().String("tailnet", "", "named Tailscale network (see 'codebox config list')")

	if err := cmd.RegisterFlagCompletionFunc("tailnet", completeTailnets); err != nil {
		panic(err)
	}
}

func completeTailnets(cmd *cobra.Command, _ []string, prefix string) ([]string, cobra.ShellCompDirective) {
	f, err := config.LoadTailnets(cmd.Flag("data-dir").Value.String())
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	return slices.DeleteFunc(f.TailnetNames(), func(s string) bool { return !strings.HasPrefix(s, prefix) }), cobra.ShellCompDirectiveNoFileComp
}

// completionTimeout bounds how long completing a box name waits for the
// tailnet.
const completionTimeout = 3 * time.Second

// completeProviderNames suggests local instances without resolving credentials.
func completeProviderNames(reg *provider.Registry) func(
	*cobra.Command, []string, string,
) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		f, err := config.Load(cmd.Flag("data-dir").Value.String())
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		names := reg.Names()
		if f != nil {
			names = f.Names()
		}

		var out []string

		for _, name := range names {
			if strings.HasPrefix(name, toComplete) {
				out = append(out, name)
			}
		}

		return out, cobra.ShellCompDirectiveNoFileComp
	}
}
