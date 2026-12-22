package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/profile"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
	"github.com/plombardi89/codebox/internal/terminal"
)

func newUpCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "up <name>",
		Short: "Create or start a codebox",
		Long: "Create a codebox, or start an existing one.\n\n" +
			"Starting an existing box reuses its profile and settings. Connect to\n" +
			"Tailscale to wait for it, or use --wait 0 to skip the wait. --profile\n" +
			"applies only when a box is created; use --recreate to change it.\n\n" +
			"Codebox searches all configured accounts before creating a box. For a new\n" +
			"box, use --provider to override the default shown by 'codebox config list'.\n" +
			"If an account is unavailable, explicitly select an instance that responded.\n" +
			"Use --new to create a box when another Tailscale machine has its hostname.\n\n" +
			"--recreate destroys the box's VM and boot disk and builds a new one with\n" +
			"fresh cloud-init configuration. It asks for confirmation; pass --yes in\n" +
			"scripts.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUp(cmd, args, reg, *dataDir, log)
		},
	}

	addProviderFlag(cmd, reg, "provider instance for a new box; defaults to Hetzner without config.yaml")
	addTailnetFlag(cmd)
	cmd.Flags().Bool("recreate", false, "destroy the box's VM and disk and recreate it with fresh cloud-init config")
	cmd.Flags().Bool("new", false, "create the box even though a machine on the tailnet has its hostname")
	cmd.Flags().String("profile", "", "box profile name to load from <data-dir>/profiles/<name>.yaml")

	// Each provider contributes its own namespaced flags, so adding a
	// provider requires no changes here.
	registerProviderFlags(cmd, reg)

	addWaitFlag(cmd, "10m")
	addConfirmFlag(cmd)

	return cmd
}

// errAborted reports that the user declined a confirmation prompt.
var errAborted = errors.New("aborted")

// errNamesake reports a machine on the tailnet with the hostname of a box no
// provider here has.
var errNamesake = errors.New("a machine on the tailnet has the box's hostname")

// upRun is one 'codebox up'.
type upRun struct {
	lifecycle
	dataDir string
	name    string
	network network
	secrets provider.Secrets

	// p is the box's provider, cfg its configuration, and box the box.
	p   provider.Provider
	cfg provider.Config
	box *provider.Box

	// exclude are the machines on the tailnet with the box's hostname before
	// its VM was created, if it was, which are not the box's new machine.
	exclude []string
}

func runUp(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	name := args[0]

	// Parsed first: a mistyped --wait must fail before anything is created
	// or, with --recreate, destroyed.
	wait, err := waitTimeout(cmd)
	if err != nil {
		return err
	}

	// A wait records the machine in the local SSH config. Check its path
	// before spending time or money on a VM, or destroying one to rebuild it.
	if wait > 0 {
		if err := checkSSHDir(dataDir); err != nil {
			return err
		}
	}

	// Serialize codebox commands on this box on this machine: without it,
	// two 'up' runs could each find no box, and each create one.
	release, err := lockBox(name, log)
	if err != nil {
		return err
	}

	// The lock is released early, before waiting for SSH.
	defer release()

	found, err := findBox(cmd, reg, dataDir, name, log)
	if err != nil {
		return err
	}

	if found.box != nil && found.box.Status == provider.StatusDeleting {
		return explain(nil, fmt.Sprintf("Box %q is being deleted.", name),
			"Check 'codebox ls' and wait for deletion to finish before reusing the name.")
	}

	var net network
	if found.box == nil || found.box.Status == provider.StatusIncomplete || boolFlag(cmd, "recreate") || wait > 0 || cmd.Flags().Changed("tailnet") {
		net, err = networkForUp(cmd, found)
		if err != nil {
			return err
		}
	} else {
		// The progress heading can still name the recorded network offline.
		net.Name = found.file.TailnetForDomain(found.box.Network.Domain)
	}

	u := &upRun{
		lifecycle: lifecycle{cmd: cmd, log: log, instance: found.Name, tailnetName: net.Name}, dataDir: dataDir, name: name,
		p: found.Backend, cfg: found.Config, box: found.box, network: net, secrets: found.secrets,
	}

	switch {
	case found.box == nil:
		err = u.createNew(found)
	case boolFlag(cmd, "recreate"):
		err = u.recreate()
	case found.box.Status == provider.StatusIncomplete:
		err = u.finishCreate()
	default:
		err = u.resume(wait > 0, found)
	}

	u.end(err)

	// The user declined, and confirm said so.
	if errors.Is(err, errAborted) {
		return nil
	}

	if err != nil {
		return err
	}

	// Released before waiting for SSH, which can take minutes, and needs
	// nothing of the lock: what is reached is checked against the tailnet.
	release()

	return u.finish(wait)
}

// createNew creates the box, which no provider has, with --provider.
func (u *upRun) createNew(found *lookup) error {
	if errors.Is(found.selectedErr, provider.ErrNotConfigured) {
		return fmt.Errorf("provider %q: %w", u.instance, found.selectedErr)
	}

	// A provider that could not be asked may have the box: creating it
	// elsewhere would make two. The user may say where it is to be all the
	// same, once that provider has been asked: the tailnet still has the
	// other box's machine, if it ever joined.
	if len(found.failed) > 0 {
		if !u.cmd.Flags().Changed("provider") || found.selectedErr != nil {
			if len(found.searched) == 0 {
				return found.notFound()
			}

			return withHint(found.notFound(), "To create the box anyway, use --provider to select a provider that was searched.")
		}

		u.log.Warn("creating the box although a provider could not be searched for it", "name", u.name,
			"provider", u.instance, "error", errors.Join(found.failed...))
	}

	return u.finishCreate()
}

// finishCreate creates a new box or finishes one whose VM is missing. Only
// a new box needs --new to share its hostname with an existing machine.
func (u *upRun) finishCreate() error {
	fresh := u.box == nil
	if fresh {
		u.box = &provider.Box{Name: u.name, Provider: u.p.Name(), Instance: u.instance}
		u.heading("Creating", u.box, u.cfg)
	} else {
		u.heading("Finishing setup for", u.box, u.cfg)
	}

	u.step("Checking prerequisites")

	req, err := u.createRequest()
	if err != nil {
		return err
	}

	if u.exclude, err = u.namesakes(fresh && !boolFlag(u.cmd, "new")); err != nil {
		return err
	}

	if fresh {
		u.box.Network = u.network.Network
	}

	return u.up(req)
}

// recreate validates and builds the request for a new VM, asks for
// confirmation, and only then destroys the box's existing VM and disk, and
// creates the new one.
//
// A typo in --profile or a missing TAILSCALE_AUTHKEY thus fails before
// anything on the disk is lost.
func (u *upRun) recreate() error {
	u.heading("Recreating", u.box, u.cfg)
	u.step("Checking prerequisites")

	req, err := u.createRequest()
	if err != nil {
		return withHint(err, "Nothing was destroyed.")
	}

	// Whatever the provider can tell up front about a request it would
	// otherwise refuse only once the VM is gone.
	if err := u.p.CheckRebuild(u.cmd.Context(), req); err != nil {
		return withHint(operationError("recreate", u.name, err), "Nothing was destroyed.")
	}

	if u.exclude, err = u.namesakes(false); err != nil {
		return withHint(err, "Nothing was destroyed.")
	}

	u.end(nil)

	ok, err := confirm(u.cmd, fmt.Sprintf(
		"Recreate box %q? This deletes the current virtual machine or container and all data on its disk or volumes. "+
			"This cannot be undone.", u.name))
	if err != nil {
		return err
	}

	if !ok {
		return errAborted
	}

	if u.network.Domain != "" {
		if err := u.checkNetwork(); err != nil {
			return withHint(err, "Nothing was destroyed.")
		}
	}

	u.step("Checking existing resources")

	if err := u.p.DestroyVM(u.cmd.Context(), req); err != nil {
		return operationError("remove the existing machine for", u.name, err)
	}

	u.step("Preparing replacement")

	return u.up(req)
}

// resume starts the box, which has a VM. It needs no auth key, profile or
// cloud-init: those apply only to creating a VM, and a provider that finds
// the VM gone asks for them with ErrNeedsCreate.
func (u *upRun) resume(wait bool, found *lookup) error {
	action := "Starting"
	if u.box.Status == provider.StatusUp {
		action = "Checking"
	}

	u.heading(action, u.box, nil)
	u.step("Checking prerequisites")

	if u.cmd.Flags().Changed("profile") && stringFlag(u.cmd, "profile") != u.box.Profile {
		return explain(nil, fmt.Sprintf("Box %q already exists with a different profile.", u.name),
			"Omit --profile to keep the current box, or add --recreate to replace it and erase its data.")
	}

	// Creates already check the local client when looking for namesakes.
	// A stopped VM need not be online yet; only our own client must be.
	if wait {
		if err := u.checkNetwork(); err != nil {
			return withHint(explainUnreachable(u.name, err), "Use --wait 0 to start the box without waiting for SSH.")
		}
	}

	req := provider.Request{Box: u.box, Config: u.cfg, Progress: u.step}

	u.log.Debug("calling provider.Up", "provider", u.instance, "name", u.name)

	err := u.p.Up(u.cmd.Context(), req)
	// A plain --wait 0 resume needs no local network unless the provider
	// asks for a rejoin or a replacement machine.
	if u.network.keyEnv == "" && (errors.Is(err, provider.ErrNeedsJoin) || errors.Is(err, provider.ErrNeedsCreate)) {
		net, networkErr := networkForUp(u.cmd, found)
		if networkErr != nil {
			return networkErr
		}

		u.network, u.tailnetName = net, net.Name
	}

	if errors.Is(err, provider.ErrNeedsJoin) {
		if err := u.checkNetwork(); err != nil {
			return err
		}

		req.RejoinKey = u.secrets.Lookup(u.network.keyEnv)
		if req.RejoinKey.IsZero() {
			return explain(err, fmt.Sprintf("Box %q needs to rejoin Tailscale.", u.name),
				"Set "+u.network.keyEnv+" to a fresh, pre-approved key and retry. The box keeps its data.")
		}

		u.log.Warn("the box is not on the tailnet; joining it again", "name", u.name)
		err = u.p.Up(u.cmd.Context(), req)
	}

	if errors.Is(err, provider.ErrNeedsCreate) {
		u.end(nil)
		u.log.Warn("the box is missing resources; creating them again", "name", u.name)

		return u.finishCreate()
	}

	if err != nil {
		return operationError("start", u.name, err)
	}

	return nil
}

// up asks the provider to create the box's VM, as req says.
func (u *upRun) up(req provider.Request) error {
	u.log.Debug("calling provider.Up", "provider", u.instance, "name", u.name)

	if err := u.p.Up(u.cmd.Context(), req); err != nil {
		return operationError("create", u.name, err)
	}

	return nil
}

// finish waits up to timeout for the box to be ready, on its machine on the
// tailnet, records that machine in codebox's ssh_config and known_hosts, and
// prints a summary.
func (u *upRun) finish(timeout time.Duration) error {
	var (
		host     string
		setupErr error
	)

	if timeout > 0 {
		find := func(ctx context.Context) (*tailnet.Peer, error) {
			return findMachine(ctx, u.name, &u.network, u.exclude)
		}

		peer, err := waitForSSH(u.cmd.Context(), u.cmd.ErrOrStderr(), timeout, u.log, find)

		// A box whose setup failed is up: its machine is recorded, so that
		// it can be looked into, and then 'up' fails, saying so.
		if errors.Is(err, errSetupFailed) {
			setupErr = withHint(err, fmt.Sprintf("Run 'codebox ssh %s' to investigate. To rebuild and erase the box's data, "+
				"add --recreate to the command.", u.name))
			err = nil
		}

		if err != nil {
			return explainUnreachable(u.name, err)
		}

		pin := sshconfig.TailnetPin{Domain: u.network.Domain, ID: u.network.ID, ProviderVerified: u.box.Network.Domain != ""}
		if err := recordMachine(u.dataDir, u.name, peer, pin); err != nil {
			return err
		}

		host = peer.Address()
	}

	out := terminal.New(u.cmd.OutOrStdout())
	status := u.box.Status

	if status == provider.StatusUp && setupErr == nil {
		status = out.Success(status)
	}

	if out.Interactive() {
		detail := out.Dim("Readiness not checked")
		if host != "" {
			detail = fromBox([]byte(host))
		}

		if setupErr != nil {
			detail += "  " + out.Failure("Setup failed")
		}

		_, err := fmt.Fprintf(out, "%s is %s.  %s\n", out.Bold(u.name), status, detail)

		return errors.Join(err, setupErr)
	}

	_, err := fmt.Fprintf(out, "Name:     %s\nProvider: %s\nStatus:   %s\nHost:     %s\n",
		out.Bold(u.name), u.instance, status, dash(host))

	return errors.Join(err, setupErr)
}

// namesakes returns the IDs of the machines on the tailnet with the box
// name's hostname, which a create about to be made must not take for the
// box's new machine.
//
// With guard set, for a box no provider here has, any such machine refuses
// the create: it is a box this machine cannot see -- of an account it has no
// credentials for, or deleted with its machine left on the tailnet -- and a
// second box of the name would be one too many. A tailnet that cannot be
// read refuses any create, and so does a machine of the name with no ID: the
// new machine could not be told apart.
func (u *upRun) namesakes(guard bool) ([]string, error) {
	name := u.name

	st, err := readTailnet(u.cmd.Context())
	if err != nil {
		return nil, withHint(explainUnreachable(name, err), "Could not check for existing Tailscale machines; nothing was created.")
	}

	if err := u.network.check(st); err != nil {
		return nil, err
	}

	peers := st.Namesakes(name)
	ids := make([]string, 0, len(peers))
	described := make([]string, 0, len(peers))

	for _, p := range peers {
		if p.ID == "" {
			return nil, explain(nil, fmt.Sprintf("Tailscale machine %q reports no node ID.", p.Name()),
				"Cannot distinguish it from a new box. Nothing was created.",
				"Check the machine and remove it only if it is stale: "+adminConsole)
		}

		ids = append(ids, p.ID)

		online := "offline"
		if p.Online {
			online = "online"
		}

		described = append(described, fmt.Sprintf("%s (%s, tags %v)", terminal.Line(p.Name()), online, p.Tags))
	}

	if guard && len(peers) > 0 {
		return nil, explain(errNamesake, fmt.Sprintf("Tailscale already has a machine matching box %q.", name),
			strings.Join(described, "\n"), "It may belong to another account. Remove only stale entries: "+adminConsole,
			"To create a separate box with the same name, add --new.")
	}

	return ids, nil
}

func (u *upRun) checkNetwork() error {
	st, err := readTailnet(u.cmd.Context())
	if err != nil {
		return err
	}

	return u.network.check(st)
}

// createRequest loads the inputs only creation needs. The provider validates
// the packages as it prepares the VM or container, before any writes.
func (u *upRun) createRequest() (provider.Request, error) {
	key := u.secrets.Lookup(u.network.keyEnv)
	if key.IsZero() {
		return provider.Request{}, explain(nil, u.network.keyEnv+" is not set.",
			fmt.Sprintf("Set it to a fresh, pre-approved key with the %s tag.\nGenerate a key at https://login.tailscale.com/admin/settings/keys", terminal.Line(u.network.tag)))
	}

	// Keep the recorded profile unless overridden. --profile= clears it.
	if u.cmd.Flags().Changed("profile") {
		u.box.Profile = stringFlag(u.cmd, "profile")
	}

	in := &provider.CreateInputs{AuthKey: key}

	if u.box.Profile != "" {
		prof, err := profile.Load(u.dataDir, u.box.Profile)
		if pathErr, ok := errors.AsType[*os.PathError](err); ok && errors.Is(pathErr, os.ErrNotExist) {
			return provider.Request{}, explain(err, fmt.Sprintf("Profile %q not found.", u.box.Profile),
				fmt.Sprintf("Check --profile or create %q.", pathErr.Path))
		}

		if err != nil {
			return provider.Request{}, err
		}

		in.Packages = prof.Packages
		u.log.Debug("using box profile", "profile", u.box.Profile, "packages", in.Packages)
	}

	return provider.Request{Box: u.box, Config: u.cfg, Create: in, Progress: u.step}, nil
}
