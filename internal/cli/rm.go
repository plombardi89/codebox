package cli

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/terminal"
)

// adminConsole is where a tailnet's machines are removed.
const adminConsole = "https://login.tailscale.com/admin/machines"

func newRmCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"delete", "destroy"},
		Short:   "Delete a codebox and its cloud resources",
		Long: "Delete a codebox: its VM, and every resource its provider has of it. An Azure\n" +
			"box's resource group is deleted, with everything in it. By default, rm returns\n" +
			"when Azure accepts deletion. Use --wait to wait for completion.\n\n" +
			"This is irreversible. Use 'codebox down' to stop a box without deleting it.\n\n" +
			"A cloud box's machine stays on the tailnet, offline, until you remove it in the\n" +
			"Tailscale admin console: codebox does not log a VM out, as a VM that outlived\n" +
			"a failed delete would then run, and bill, out of sight. Until it is removed,\n" +
			"'codebox up' of the name refuses to create a box, unless given --new.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRm(cmd, args, reg, *dataDir, log)
		},
	}

	addConfirmFlag(cmd)
	cmd.Flags().Bool("wait", false, "wait for Azure to finish deleting the resource group")
	addProviderFlag(cmd, reg, "provider instance to use if another account is unavailable")
	registerProviderFlags(cmd, reg)

	return cmd
}

func runRm(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) error {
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

	where := displayProvider(found.Name, found.box.Provider)
	if network := found.file.TailnetForDomain(found.box.Network.Domain); network != "" {
		where += " on tailnet " + network
	}

	prompt := fmt.Sprintf("Delete box %q on %s (%s) and all of its resources?", name, where,
		describeResources(found.box))

	if w, ok := found.Backend.(provider.DeleteWarner); ok {
		if warning := w.DeleteWarning(found.box); warning != "" {
			prompt += " " + warning
		}
	}

	prompt += " This cannot be undone."

	if ok, err := confirm(cmd, prompt); err != nil || !ok {
		return err
	}

	l := lifecycle{cmd: cmd, log: log, instance: found.Name}
	req := l.prepareShutdown("Deleting", dataDir, found)
	req.BackgroundDelete = !boolFlag(cmd, "wait")
	err = found.Backend.Delete(cmd.Context(), req)
	l.end(err)

	if err != nil {
		return operationError("delete", name, err)
	}

	if err := sshconfig.RemoveBox(dataDir, name); err != nil {
		log.Warn("could not remove the box's SSH config entry", "error", err)
	}

	if found.box.Status == provider.StatusDeleting {
		out := terminal.New(cmd.OutOrStdout())
		_, err = fmt.Fprintf(out, "Deletion requested for %s. %s is deleting resources in the background.\n",
			out.Bold(name), where)

		writeProgress(cmd.ErrOrStderr(), "Check 'codebox ls' for progress or run 'codebox rm %s --wait'.\n"+
			"After deletion, remove this box's machine in the Tailscale admin console: %s\n", name, adminConsole)

		return err
	}

	if err := lifecycleResult(cmd, name, "deleted"); err != nil {
		return err
	}

	return reportMachineLeft(cmd, found, log)
}

// longID matches an ID too long to read, such as a podman image's, which is
// shown by its first twelve digits, as podman shows it.
var longID = regexp.MustCompile(`\b([0-9a-f]{12})[0-9a-f]{20,}\b`)

// describeResources lists what the provider found of box -- its resources,
// and the settings their labels record -- for the user to confirm deleting.
func describeResources(box *provider.Box) string {
	var parts []string

	for _, k := range slices.Sorted(maps.Keys(box.Resources)) {
		if k == "subscription_id" {
			continue
		}

		parts = append(parts, k+" "+longID.ReplaceAllString(box.Resources[k], "$1"))
	}

	if len(parts) == 0 {
		return "none listed"
	}

	return strings.Join(parts, ", ")
}

// reportMachineLeft tells the user of the machines the tailnet still lists
// with the deleted box name's hostname and tag, which only the admin console
// removes: most likely the box's, but the tailnet cannot tell them from
// another account's box of the name. A tailnet that
// cannot be read is passed over: the box is deleted all the same.
func reportMachineLeft(cmd *cobra.Command, found *lookup, log *slog.Logger) error {
	name := found.box.Name
	n := found.box.Network

	ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
	defer cancel()

	st, err := readTailnet(ctx)
	if err != nil {
		log.Debug("could not read the tailnet to tell whether the box's machine is on it", "error", err)

		return nil
	}

	if !matchesNetwork(n, st) {
		return nil
	}

	active := found.file.TailnetForDomain(st.Domain)
	tag := configuredTag(found.file.Tailnets[active]["tag"])

	var left []string

	for _, p := range st.Namesakes(name) {
		if p.Tagged(tag) {
			left = append(left, p.Name())
		}
	}

	if len(left) == 0 {
		return nil
	}

	_, err = fmt.Fprintf(cmd.ErrOrStderr(), "Tailscale still lists machines matching this box: %s.\n"+
		"Remove only this box's machines in the Tailscale admin console: %s\n"+
		"To reuse the name while a matching machine is listed, run 'codebox up %s --new'.\n",
		strings.Join(left, ", "), adminConsole, name)

	return err
}
