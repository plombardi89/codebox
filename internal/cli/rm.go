package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"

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
			"which is unrecoverable on providers that cannot enumerate boxes.\n\n" +
			"--forget is the escape hatch for a box codebox can no longer manage -- its\n" +
			"state is unreadable, its provider is gone, or its cloud account no longer\n" +
			"exists. It removes only the local state, after listing what codebox had\n" +
			"recorded so any cloud resources can be found and removed by hand.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRm(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().Bool("keep-local", false,
		"delete the cloud resources but keep the local state directory and SSH keys")
	cmd.Flags().Bool("forget", false,
		"remove only the local state, without touching the cloud; for boxes codebox can no longer manage")
	cmd.MarkFlagsMutuallyExclusive("keep-local", "forget")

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

	forget, err := getBoolFlag(cmd, "forget")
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

	if forget {
		return forgetBox(cmd, dataDir, name, log)
	}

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

	stateFile := state.Path(datadir.BoxDir(dataDir, name))

	// A box deleted earlier with --keep-local has nothing left in the cloud.
	if st.Status != state.StatusDeleted {
		req := provider.Request{Box: st, Config: cfg}

		// The public key identifies the box's resources to a provider that
		// has to find them without a recorded ID.
		if pub, err := sshkey.ReadPublicKey(datadir.SSHDir(dataDir, name)); err == nil {
			req.SSHPublicKey = pub
		}

		if err := deleteRemote(cmd, p, req, dataDir, stateFile, log); err != nil {
			return err
		}
	}

	if err := sshconfig.RemoveBoxEntry(dataDir, name); err != nil {
		log.Warn("could not remove SSH config entry", "error", err)
	}

	if keepLocal {
		st.SetDeleted()

		if err := state.Save(stateFile, st, log); err != nil {
			return fmt.Errorf("saving state: %w", err)
		}

		_, err := fmt.Fprintf(cmd.OutOrStdout(),
			"Deleted the cloud resources for %s. Local state and SSH keys were kept; "+
				"'codebox up %s' creates it again.\n", name, name)

		return err
	}

	log.Info("removing local storage", "name", name)

	if err := datadir.RemoveBoxDir(dataDir, name); err != nil {
		return fmt.Errorf("removing local storage: %w", err)
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted codebox %s.\n", name)

	return err
}

// deleteRemote deletes a box's cloud resources.
//
// The box's state is saved whether or not Delete succeeds: a provider clears
// the identifier of each resource it removes, so after a partial failure the
// saved state names exactly what is left for a retry to clean up.
func deleteRemote(
	cmd *cobra.Command, p provider.Provider, req provider.Request, dataDir, stateFile string, log *slog.Logger,
) error {
	name := req.Box.Name

	leaveTailnet(cmd, p, req, sshkey.PrivateKeyPath(datadir.SSHDir(dataDir, name)), log)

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

	deleteErr := p.Delete(cmd.Context(), req)

	if err := state.Save(stateFile, req.Box, log); err != nil {
		log.Error("could not persist box state", "name", name, "error", err)
	}

	if deleteErr != nil {
		return fmt.Errorf("deleting remote resources: %w", deleteErr)
	}

	return nil
}

// forgetBox removes a box's local state without touching the cloud.
//
// Every other path through 'rm' needs a readable state file, a registered
// provider and a successful Delete. When one of those is permanently gone --
// a corrupt file, a removed provider, a deleted cloud account -- the box would
// otherwise stay listed forever, its name unusable. This lists what codebox
// recorded, so any cloud resources can still be found, and asks before
// forgetting it.
func forgetBox(cmd *cobra.Command, dataDir, name string, log *slog.Logger) error {
	boxDir := datadir.BoxDir(dataDir, name)

	if _, err := os.Stat(boxDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w %q (run 'codebox ls' to see available boxes)", errNoSuchBox, name)
		}

		return err
	}

	errOut := cmd.ErrOrStderr()

	if err := describeRecordedResources(errOut, boxDir); err != nil {
		return err
	}

	ok, err := confirm(cmd, fmt.Sprintf(
		"codebox will stop tracking %q. Any cloud resources listed above will keep running and "+
			"billing until you remove them yourself. Continue?", name))
	if err != nil {
		return err
	}

	if !ok {
		_, err := fmt.Fprintln(errOut, "Aborted.")

		return err
	}

	if err := mutagen.EnsureInstalled(cmd.Context()); err == nil {
		if err := mutagen.StopSessions(cmd.Context(), cmdStreams(cmd), name, log); err != nil {
			log.Warn("could not terminate file sync sessions; they may keep retrying", "error", err)
		}
	}

	if err := sshconfig.RemoveBoxEntry(dataDir, name); err != nil {
		log.Warn("could not remove SSH config entry", "error", err)
	}

	if err := datadir.RemoveBoxDir(dataDir, name); err != nil {
		return fmt.Errorf("removing local storage: %w", err)
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Forgot codebox %s. Its cloud resources, if any, were not touched.\n", name)

	return err
}

// describeRecordedResources prints what a box's state records about its cloud
// resources, or why it cannot be read.
func describeRecordedResources(w io.Writer, boxDir string) error {
	st, err := state.Load(state.Path(boxDir))
	if err != nil {
		_, err := fmt.Fprintf(w, "The box's state cannot be read (%v), so its cloud resources are unknown.\n", err)

		return err
	}

	if _, err := fmt.Fprintf(w, "Provider: %s\n", dash(st.Provider)); err != nil {
		return err
	}

	keys := slices.Sorted(maps.Keys(st.ProviderData))
	if len(keys) == 0 {
		_, err := fmt.Fprintln(w, "No cloud resources are recorded.")

		return err
	}

	if _, err := fmt.Fprintln(w, "Recorded cloud resources:"); err != nil {
		return err
	}

	for _, k := range keys {
		if _, err := fmt.Fprintf(w, "  %s: %s\n", k, st.ProviderData[k]); err != nil {
			return err
		}
	}

	return nil
}
