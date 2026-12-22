package cli

import (
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/provider"
)

func newDownCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "down <name>",
		Short: "Stop a codebox",
		Long: "Stop a codebox's VM, leaving its cloud resources in place so it can be\n" +
			"restarted with 'codebox up'.\n\n" +
			"To delete a box permanently, use 'codebox rm'.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDown(cmd, args, reg, *dataDir, log)
		},
	}

	addProviderFlag(cmd, reg, "provider instance to use if another account is unavailable")
	registerProviderFlags(cmd, reg)

	return cmd
}

func runDown(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	name := args[0]

	release, err := lockBox(name, log)
	if err != nil {
		return err
	}

	defer release()

	found, err := findBox(cmd, reg, dataDir, name, log)
	if err != nil {
		return err
	}

	if err := found.requireBox(); err != nil {
		return err
	}

	// The provider is asked even for a box that is stopped: a status of
	// "stopped" does not say whether the VM is still billed, as an Azure VM
	// stopped from inside the guest stays allocated. Down is idempotent.
	l := lifecycle{cmd: cmd, log: log, instance: found.Name}
	err = found.Backend.Down(cmd.Context(), l.prepareShutdown("Stopping", dataDir, found))
	l.end(err)

	if err != nil {
		return operationError("stop", name, err)
	}

	if found.box.Status == provider.StatusIncomplete {
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s is incomplete. Nothing to stop.\n", name)

		return err
	}

	return lifecycleResult(cmd, name, "stopped")
}
