package cli

import (
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

func newRmCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"delete", "destroy"},
		Short:   "Delete a codebox and its cloud resources",
		Long: "Delete a codebox: stop the VM, destroy its cloud resources, and remove the\n" +
			"local state directory and SSH keys.\n\n" +
			"This is irreversible. Use 'codebox down' to stop a box without deleting it.\n\n" +
			"Deleting remote resources and local state together is deliberate: removing\n" +
			"only the local state would leave a running, billed VM with no record of it,\n" +
			"which is unrecoverable on providers that cannot enumerate boxes.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRm(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().Bool("keep-local", false,
		"delete the cloud resources but keep the local state directory and SSH keys")

	addConfirmFlag(cmd)
	registerProviderFlags(cmd, reg)

	return cmd
}

func runRm(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	name := args[0]

	keepLocal, err := getBoolFlag(cmd, "keep-local")
	if err != nil {
		return err
	}

	unlock, err := state.LockBox(dataDir, name)
	if err != nil {
		return err
	}

	defer func() {
		if err := unlock(); err != nil {
			log.Warn("releasing box lock", "error", err)
		}
	}()

	st, err := loadBoxByName(dataDir, name)
	if err != nil {
		return err
	}

	p, err := reg.Get(st.Provider)
	if err != nil {
		return fmt.Errorf("getting provider: %w", err)
	}

	cfg, err := p.ParseConfig(cmd.Flags())
	if err != nil {
		return err
	}

	prompt := fmt.Sprintf(
		"Delete codebox %q and all of its %s resources? This cannot be undone.", name, st.Provider,
	)

	ok, err := confirm(cmd, prompt)
	if err != nil {
		return err
	}

	if !ok {
		_, err := fmt.Fprintln(cmd.ErrOrStderr(), "Aborted.")

		return err
	}

	req := provider.Request{Box: st, Config: cfg}

	leaveTailnet(cmd, st, sshkey.PrivateKeyPath(datadir.SSHDir(dataDir, name)), log)

	// Terminate file sync sessions first: left running they retry against a
	// host that is about to disappear.
	if err := mutagen.EnsureInstalled(cmd.Context()); err == nil {
		if err := mutagen.StopSessions(cmd.Context(), cmdStreams(cmd), name, log); err != nil {
			log.Warn("could not terminate file sync sessions; they may keep retrying", "error", err)
		}
	}

	log.Info("deleting remote resources", "name", name)

	if _, err := fmt.Fprintf(cmd.ErrOrStderr(),
		"Deleting %s; this can take several minutes...\n", name); err != nil {
		return err
	}

	if err := p.Delete(cmd.Context(), req); err != nil {
		return fmt.Errorf("deleting remote resources: %w", err)
	}

	if err := sshconfig.RemoveBoxEntry(dataDir, name); err != nil {
		log.Warn("could not remove SSH config entry", "error", err)
	}

	if keepLocal {
		st.SetDown()

		if err := state.Save(state.Path(datadir.BoxDir(dataDir, name)), st, log); err != nil {
			return fmt.Errorf("saving state: %w", err)
		}

		_, err := fmt.Fprintf(cmd.OutOrStdout(),
			"Deleted the cloud resources for %s. Local state and SSH keys were kept.\n", name)

		return err
	}

	log.Info("removing local storage", "name", name)

	if err := datadir.RemoveBoxDir(dataDir, name); err != nil {
		return fmt.Errorf("removing local storage: %w", err)
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted codebox %s.\n", name)

	return err
}
