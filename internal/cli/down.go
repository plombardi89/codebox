package cli

import (
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/mutagen"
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

	if st.Status == state.StatusDeleted {
		return errDeletedBox(name)
	}

	p, err := reg.Get(st.Provider)
	if err != nil {
		return fmt.Errorf("getting provider: %w", err)
	}

	cfg, err := p.ParseConfig(cmd.Flags())
	if err != nil {
		return err
	}

	// The cached status can be stale: a box started from the cloud console
	// or another machine was reported "already stopped" and left running
	// and billing. Ask the provider before taking the cache's word for it.
	if st.Status == state.StatusDown {
		live := *st
		if err := p.Status(cmd.Context(), provider.Request{Box: &live, Config: cfg}); err != nil {
			log.Warn("could not confirm the box is stopped", "name", name, "error", err)
		}

		if live.Status != state.StatusUp {
			_, err := fmt.Fprintf(cmd.ErrOrStderr(), "codebox %s is already stopped.\n", name)

			return err
		}

		log.Info("box is recorded as stopped but is running; stopping it", "name", name)
	}

	log.Info("stopping box", "name", name)

	// Best-effort: terminate any mutagen file sync sessions for this box.
	// Sessions left running retry against a stopped host indefinitely.
	if err := mutagen.EnsureInstalled(cmd.Context()); err == nil {
		if err := mutagen.StopSessions(cmd.Context(), cmdStreams(cmd), name, log); err != nil {
			log.Warn("could not terminate file sync sessions; they may keep retrying", "error", err)
		}
	}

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

	if err := p.Down(cmd.Context(), provider.Request{Box: st, Config: cfg}); err != nil {
		return fmt.Errorf("stopping box: %w", err)
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "codebox %s stopped\n", name)

	return err
}
