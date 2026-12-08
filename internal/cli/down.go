package cli

import (
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

func newDownCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "down <name>",
		Short: "Stop a codebox",
		Long: "Stop a codebox's VM, leaving its cloud resources and local state in place\n" +
			"so it can be restarted with 'codebox up'.\n\n" +
			"To delete a box permanently, use 'codebox rm'.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDown(cmd, args, reg, *dataDir, log)
		},
	}

	registerProviderFlags(cmd, reg)

	return cmd
}

func runDown(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	name := args[0]

	release, err := lockBoxToChange(dataDir, name, log)
	if err != nil {
		return err
	}

	defer release()

	st, err := loadBoxByName(dataDir, name)
	if err != nil {
		return err
	}

	if st.Status == state.StatusDeleted {
		return errDeletedBox(name)
	}

	p, cfg, err := boxProvider(cmd, reg, st)
	if err != nil {
		return err
	}

	req, err := existingBoxRequest(dataDir, st, cfg)
	if err != nil {
		return err
	}

	// The provider is asked even for a box recorded as stopped: the record
	// can be stale -- a box started from the cloud console -- and a status of
	// "stopped" does not say whether the VM is still billed, as an Azure VM
	// stopped from inside the guest stays allocated. Down is idempotent.
	log.Info("stopping box", "name", name)

	stopSyncSessions(cmd, dataDir, name, log)

	if _, err := fmt.Fprintf(cmd.ErrOrStderr(),
		"Stopping %s; this can take a minute...\n", name); err != nil {
		return err
	}

	// Persist on every path: Down may have changed provider data before
	// failing.
	defer func() {
		if err := state.Save(state.Path(datadir.BoxDir(dataDir, name)), st, log); err != nil {
			log.Error("could not persist box state", "name", name, "error", err)
		}
	}()

	if err := p.Down(cmd.Context(), req); err != nil {
		return fmt.Errorf("stopping box: %w", explainRefusal(name, err))
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "codebox %s stopped\n", name)

	return err
}
