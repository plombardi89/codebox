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

	addProviderFlag(cmd, reg, "", "the provider whose box to stop, should another not answer")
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

	found, err := findBox(cmd, reg, name, log)
	if err != nil {
		return err
	}

	if err := found.requireBox(); err != nil {
		return err
	}

	// The provider is asked even for a box that is stopped: a status of
	// "stopped" does not say whether the VM is still billed, as an Azure VM
	// stopped from inside the guest stays allocated. Down is idempotent.
	log.Debug("stopping box", "name", name)

	stopSyncSessions(cmd, dataDir, name, log)

	if _, err := fmt.Fprintf(cmd.ErrOrStderr(),
		"Stopping %s; this can take a minute...\n", name); err != nil {
		return err
	}

	if err := found.p.Down(cmd.Context(), provider.Request{Box: found.box, Config: found.cfg}); err != nil {
		return fmt.Errorf("stopping box: %w", explainRefusal(name, err))
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "codebox %s stopped\n", name)

	return err
}
