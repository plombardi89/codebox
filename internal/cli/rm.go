package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/statesync"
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
			"state is unreadable, its key pair is lost, its provider is gone, or its cloud\n" +
			"account no longer exists. It removes only the local state, after listing what\n" +
			"codebox had recorded so any cloud resources can be found and removed by hand.",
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
	keepLocal := boolFlag(cmd, "keep-local")

	release, err := lockBoxToChange(dataDir, name, log)
	if err != nil {
		return err
	}

	defer release()

	if boolFlag(cmd, "forget") {
		return forgetBox(cmd, dataDir, name, log)
	}

	st, err := loadBoxByName(dataDir, name)
	if err != nil {
		return err
	}

	p, cfg, err := boxProvider(cmd, reg, st)
	if err != nil {
		return err
	}

	// A box deleted earlier with --keep-local has nothing left in the cloud.
	remote := st.Status != state.StatusDeleted

	var req provider.Request

	if remote {
		if req, err = existingBoxRequest(dataDir, st, cfg); err != nil {
			return err
		}
	}

	prompt := fmt.Sprintf(
		"Delete codebox %q and all of its %s resources? This cannot be undone.", name, st.Provider,
	)

	if ok, err := confirm(cmd, prompt); err != nil || !ok {
		return err
	}

	stateFile := state.Path(datadir.BoxDir(dataDir, name))

	if remote {
		if err := deleteRemote(cmd, p, req, dataDir, stateFile, log); err != nil {
			return err
		}
	}

	if err := sshconfig.RemoveBoxEntry(dataDir, name); err != nil {
		log.Warn("could not remove SSH config entry", "error", err)
	}

	if keepLocal {
		// Whichever VM 'up' creates for the box next has a key of its own.
		// 'up' forgets this one too, so a failure here is not fatal.
		if err := hostkey.Reset(datadir.SSHDir(dataDir, name)); err != nil {
			log.Warn("could not forget the box's pinned host key", "name", name, "error", err)
		}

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

	// Terminate file sync sessions first: left running they retry against a
	// host that is about to disappear.
	stopSyncSessions(cmd, dataDir, name, log)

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
		return fmt.Errorf("deleting remote resources: %w", explainRefusal(name, deleteErr))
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
			return noSuchBox(name)
		}

		return err
	}

	if err := requireBoxDir(boxDir, datadir.SSHDir(dataDir, name)); err != nil {
		return err
	}

	errOut := cmd.ErrOrStderr()

	if err := describeRecordedResources(errOut, boxDir); err != nil {
		return err
	}

	prompt := fmt.Sprintf("codebox will stop tracking %q. Any cloud resources listed above will keep running and "+
		"billing until you remove them yourself.", name)

	if statesync.Shared(dataDir) {
		prompt += " Its state is shared: every machine sharing it forgets the box too, and removes what it has of " +
			"it, its private key included."
	}

	ok, err := confirm(cmd, prompt+" Continue?")
	if err != nil || !ok {
		return err
	}

	stopSyncSessions(cmd, dataDir, name, log)

	if err := sshconfig.RemoveBoxEntry(dataDir, name); err != nil {
		log.Warn("could not remove SSH config entry", "error", err)
	}

	if err := datadir.RemoveBoxDir(dataDir, name); err != nil {
		return fmt.Errorf("removing local storage: %w", err)
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Forgot codebox %s. Its cloud resources, if any, were not touched.\n", name)

	return err
}

// requireBoxDir refuses boxDir, the directory 'rm --forget' would remove,
// unless it shows it is a box's: it holds a state file, or a key pair in
// sshDir, or either half of one. A box whose state cannot be read still has
// its state file, and one whose state file is gone still has its keys.
//
// The directory is removed outright, whatever is in it. With the wrong data
// directory -- a project's, say -- a directory of the box's name is someone
// else's, such as the project's src.
func requireBoxDir(boxDir, sshDir string) error {
	marks := []string{state.Path(boxDir), sshkey.PrivateKeyPath(sshDir), sshkey.PublicKeyPath(sshDir)}

	for _, path := range marks {
		info, err := os.Lstat(path)

		switch {
		case err == nil && !info.IsDir():
			return nil
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("checking that %s is a box's directory: %w", boxDir, err)
		}
	}

	return fmt.Errorf("%s does not look like a box's directory: it holds no %s and no key pair in %s, so "+
		"'rm --forget' removed nothing. Check that --data-dir (or CODEBOX_DATA_DIR) is codebox's data directory; "+
		"if this is a box's directory, remove it yourself", boxDir, filepath.Base(marks[0]), sshDir)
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
