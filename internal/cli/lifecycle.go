package cli

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/terminal"
)

// lifecycle keeps one active step across CLI checks and provider operations.
// End it before a prompt, a separate readiness wait, or a final result.
type lifecycle struct {
	cmd         *cobra.Command
	log         *slog.Logger
	instance    string
	tailnetName string
	finishStep  func(error)
}

func (l *lifecycle) step(label string) {
	l.end(nil)
	l.finishStep = startStep(l.cmd.Context(), l.cmd.ErrOrStderr(), l.log, label)
}

func (l *lifecycle) end(err error) {
	if l.finishStep != nil {
		l.finishStep(err)
		l.finishStep = nil
	}
}

func providerName(name string) string {
	if name == "" {
		return name
	}

	return strings.ToUpper(name[:1]) + name[1:]
}

func displayProvider(instance, backend string) string {
	kind := providerName(backend)
	if instance != backend {
		return instance + " (" + kind + ")"
	}

	return kind
}

// Only show creation settings when a new machine will be built. Defaults in
// the flags need not describe an existing machine.
func (l *lifecycle) heading(action string, box *provider.Box, create provider.Config) {
	if l.log.Enabled(l.cmd.Context(), slog.LevelDebug) {
		l.log.Debug(action+" box", "name", box.Name, "provider", l.instance, "type", box.Provider)

		return
	}

	name := displayProvider(l.instance, box.Provider)
	out := terminal.New(l.cmd.ErrOrStderr())

	if create == nil {
		where := l.instance
		if l.tailnetName != "" {
			where += ", tailnet " + l.tailnetName
		}

		writeProgress(out, "%s %s %s\n\n", action, out.Bold(box.Name), out.Dim("("+where+")"))

		return
	}

	writeProgress(out, "%s %s\n\n  %-10s%s\n", action, out.Bold(box.Name), "Provider", name)

	if l.tailnetName != "" {
		writeProgress(out, "  %-10s%s\n", "Tailnet", l.tailnetName)
	}

	if cfg, ok := create.(provider.CreationDetails); ok {
		for _, detail := range cfg.CreationDetails(box) {
			writeProgress(out, "  %-10s%s\n", detail.Label, fromBox([]byte(detail.Value)))
		}
	}

	writeProgress(out, "\n")
}

// Stop file sync before stopping or deleting the host it would retry against.
func (l *lifecycle) prepareShutdown(action, dataDir string, found *lookup) provider.Request {
	l.tailnetName = found.file.TailnetForDomain(found.box.Network.Domain)
	l.heading(action, found.box, nil)
	stopSyncSessions(l.cmd, dataDir, found.box.Name, l.log)
	l.step("Checking resources")

	return provider.Request{Box: found.box, Config: found.Config, Progress: l.step}
}

func lifecycleResult(cmd *cobra.Command, name, status string) error {
	out := terminal.New(cmd.OutOrStdout())
	_, err := fmt.Fprintf(out, "%s %s.\n", out.Bold(name), out.Success(status))

	return err
}
