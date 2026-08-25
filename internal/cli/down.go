package cli

import (
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/state"
)

func newDownCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "down <name>",
		Short: "Stop a codebox",
		Long: "Stop a codebox, leaving its cloud resources and local state in place\n" +
			"so it can be restarted with 'codebox up'.\n\n" +
			"Use --delete to also destroy the remote resources.",
		Args: withBoxName(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDown(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().Bool("delete", false, "delete the remote resources after stopping")
	cmd.Flags().Bool("delete-local-storage", false, "remove local box directory after stopping")
	// Providers contribute their own flags.
	for _, p := range reg.All() {
		p.RegisterFlags(cmd.Flags())
	}

	return cmd
}

func runDown(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	name := args[0]
	boxDir := datadir.BoxDir(dataDir, name)
	stateFile := state.Path(boxDir)

	deleteRemote, err := getBoolFlag(cmd, "delete")
	if err != nil {
		return err
	}

	deleteLocal, err := getBoolFlag(cmd, "delete-local-storage")
	if err != nil {
		return err
	}

	// Removing the local state while leaving the cloud resources running
	// destroys the only record of what was created. For Hetzner there is no
	// discovery path at all, so the VM keeps billing with no way to find it.
	if deleteLocal && !deleteRemote {
		return fmt.Errorf(
			"--delete-local-storage without --delete would leave the cloud resources for %q running "+
				"with no local record of them; pass --delete as well, or stop the box without either flag", name)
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

	st, err := loadBox(stateFile, name)
	if err != nil {
		return err
	}

	p, err := reg.Get(st.Provider)
	if err != nil {
		return fmt.Errorf("getting provider: %w", err)
	}

	// Provider settings travel in the typed config. This used to be smuggled
	// through the box's ProviderData map because Down and Delete took no
	// options, which forced this package to import the Azure provider purely
	// to know one of its internal map keys.
	cfg, err := p.ParseConfig(cmd.Flags())
	if err != nil {
		return err
	}

	req := provider.Request{Box: st, Config: cfg}

	log.Info("stopping box", "name", name)

	// Best-effort: terminate any mutagen file sync sessions for this box.
	// Sessions left running retry against a dead host indefinitely, so a
	// failure here is worth surfacing rather than hiding at debug level.
	if err := mutagen.EnsureInstalled(cmd.Context()); err == nil {
		if err := mutagen.StopSessions(cmd.Context(), name, log); err != nil {
			log.Warn("could not terminate file sync sessions; they may keep retrying", "error", err)
		}
	}

	st, err = p.Down(cmd.Context(), req)
	req.Box = st
	if err != nil {
		return fmt.Errorf("stopping box: %w", err)
	}

	if deleteRemote {
		log.Info("deleting remote resources", "name", name)

		if err := p.Delete(cmd.Context(), req); err != nil {
			return fmt.Errorf("deleting remote resources: %w", err)
		}
	}

	// Drop the host alias whenever the box is going away. Previously this was
	// never done, so every deleted box left a stale "Host codebox-<name>"
	// block pointing at a recyclable cloud IP with a dangling IdentityFile.
	if deleteRemote || deleteLocal {
		if err := sshconfig.RemoveBoxEntry(dataDir, name); err != nil {
			log.Warn("could not remove SSH config entry", "error", err)
		}
	}

	if deleteLocal {
		log.Info("removing local storage", "name", name)

		if err := datadir.RemoveBoxDir(dataDir, name); err != nil {
			return fmt.Errorf("removing local storage: %w", err)
		}
	} else if err := state.Save(stateFile, st, log); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "codebox %s stopped\n", name)

	return err
}
