package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/profile"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/tailnet"
)

func newUpCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "up <name>",
		Short: "Create or start a codebox",
		Long: "Create a codebox, or start an existing one.\n\n" +
			"Starting an existing box needs nothing but the provider's credentials: its\n" +
			"profile and settings are recorded on its resources. --profile applies only\n" +
			"when a box is created; use --recreate to change it.\n\n" +
			"A box is created with --provider, once every provider configured here has\n" +
			"said it has no box of the name, and the tailnet that no machine has the box's\n" +
			"hostname: that would be a box of an account this machine has no credentials\n" +
			"for, or a deleted box whose machine was not removed from the tailnet. --new\n" +
			"creates the box all the same, unless such a machine reports no node ID, by\n" +
			"which to tell the box's new machine from it. When a provider configured here\n" +
			"cannot be searched, the box is created only with --provider given\n" +
			"explicitly, once that provider has been.\n\n" +
			"--recreate destroys the box's VM and boot disk and builds a new one with\n" +
			"fresh cloud-init configuration. It asks for confirmation; pass --yes in\n" +
			"scripts.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUp(cmd, args, reg, *dataDir, log)
		},
	}

	addProviderFlag(cmd, reg, hetzner.Name, "cloud provider to create a box with")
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

// createOnlyFlags configure a box when it is created. Starting an existing
// box refuses them unless they ask for what it already has: applied to it,
// they would change nothing of the box.
var createOnlyFlags = []string{"profile"}

// upRun is one 'codebox up'.
type upRun struct {
	cmd     *cobra.Command
	dataDir string
	log     *slog.Logger
	name    string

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

	// Serialize codebox commands on this box on this machine: without it,
	// two 'up' runs could each find no box, and each create one.
	release, err := lockBox(name, log)
	if err != nil {
		return err
	}

	// The lock is released early, before waiting for SSH.
	defer release()

	found, err := findBox(cmd, reg, name, log)
	if err != nil {
		return err
	}

	u := &upRun{cmd: cmd, dataDir: dataDir, log: log, name: name, p: found.p, cfg: found.cfg, box: found.box}

	switch {
	case found.box == nil:
		err = u.createNew(reg, found)
	case boolFlag(cmd, "recreate"):
		err = u.recreate()
	case found.box.Status == provider.StatusIncomplete:
		err = u.finishCreate()
	default:
		err = u.resume()
	}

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
func (u *upRun) createNew(reg *provider.Registry, found *lookup) error {
	p, err := reg.Get(stringFlag(u.cmd, "provider"))
	if err != nil {
		return err
	}

	// A provider that could not be asked may have the box: creating it
	// elsewhere would make two. The user may say where it is to be all the
	// same, once that provider has been asked: the tailnet still has the
	// other box's machine, if it ever joined.
	if len(found.failed) > 0 {
		if !u.cmd.Flags().Changed("provider") || !slices.Contains(found.searched, p.Name()) {
			return fmt.Errorf("not creating box %q: %w; pass --provider to create it all the same, with a "+
				"provider that could be searched, or fix what keeps the others from being searched, or "+
				"unset what configures them, so that they are not", u.name, found.notFound())
		}

		u.log.Warn("creating the box although a provider could not be searched for it", "name", u.name,
			"provider", p.Name(), "error", errors.Join(found.failed...))
	}

	cfg, err := p.ParseConfig(u.cmd.Flags())
	if err != nil {
		return err
	}

	u.p, u.cfg = p, cfg

	in, err := resolveCreateInputs(u.cmd, u.dataDir, "", u.log)
	if err != nil {
		return err
	}

	if u.exclude, err = namesakes(u.cmd.Context(), u.name, !boolFlag(u.cmd, "new")); err != nil {
		return err
	}

	u.log.Info("creating new box", "name", u.name, "provider", p.Name())

	u.box = &provider.Box{Name: u.name, Provider: p.Name()}

	req, err := u.createRequest(in)
	if err != nil {
		return err
	}

	return u.up(req)
}

// finishCreate creates the VM of a box that has none: one whose create was
// cut short, or whose VM was destroyed to rebuild it, or deleted out of
// band. It is created with what the box was created with, unless the flags
// say otherwise.
func (u *upRun) finishCreate() error {
	in, err := resolveCreateInputs(u.cmd, u.dataDir, u.box.Profile, u.log)
	if err != nil {
		return err
	}

	if u.exclude, err = namesakes(u.cmd.Context(), u.name, false); err != nil {
		return err
	}

	u.log.Warn("the box has no VM; creating it, with what the box was created with but for what the flags "+
		"choose", "name", u.name, "profile", in.profile)

	req, err := u.createRequest(in)
	if err != nil {
		return err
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
	in, err := resolveCreateInputs(u.cmd, u.dataDir, u.box.Profile, u.log)
	if err != nil {
		return err
	}

	req, err := u.createRequest(in)
	if err != nil {
		return fmt.Errorf("recreate: %w; nothing was destroyed", err)
	}

	// Whatever the provider can tell up front about a request it would
	// otherwise refuse only once the VM is gone.
	if err := u.p.CheckRebuild(u.cmd.Context(), req); err != nil {
		return fmt.Errorf("recreate: %w; nothing was destroyed", explainRefusal(u.name, err))
	}

	if u.exclude, err = namesakes(u.cmd.Context(), u.name, false); err != nil {
		return fmt.Errorf("recreate: %w; nothing was destroyed", err)
	}

	ok, err := confirm(u.cmd, fmt.Sprintf(
		"Recreate codebox %q? Its VM and boot disk will be destroyed, with anything on them "+
			"that is not saved elsewhere.", u.name))
	if err != nil {
		return err
	}

	if !ok {
		return errAborted
	}

	u.log.Info("recreate: deleting VM", "name", u.name)

	if err := u.p.DestroyVM(u.cmd.Context(), req); err != nil {
		return fmt.Errorf("recreate: deleting VM: %w", explainRefusal(u.name, err))
	}

	return u.up(req)
}

// resume starts the box, which has a VM. It needs no auth key, profile or
// cloud-init: those apply only to creating a VM, and a provider that finds
// the VM gone asks for them with ErrNeedsCreate.
func (u *upRun) resume() error {
	for _, flag := range createOnlyFlags {
		if u.cmd.Flags().Changed(flag) && stringFlag(u.cmd, flag) != u.box.Profile {
			return fmt.Errorf(
				"--%s applies only when a box is created, and %q already exists with a different setting; "+
					"add --recreate to the command to rebuild it with the new one", flag, u.name)
		}
	}

	req := provider.Request{Box: u.box, Config: u.cfg}

	u.log.Info("calling provider.Up", "provider", u.p.Name(), "name", u.name)

	err := u.p.Up(u.cmd.Context(), req)

	if errors.Is(err, provider.ErrNeedsJoin) {
		err = rejoin(u.cmd.Context(), u.p, req, u.name, err, u.log)
	}

	if errors.Is(err, provider.ErrNeedsCreate) {
		u.log.Warn("the box's VM is gone; creating a new one", "name", u.name)

		return u.finishCreate()
	}

	if err != nil {
		return fmt.Errorf("bringing up box: %w", explainRefusal(u.name, err))
	}

	return nil
}

// up asks the provider to create the box's VM, as req says.
func (u *upRun) up(req provider.Request) error {
	u.log.Info("calling provider.Up", "provider", u.p.Name(), "name", u.name)

	if err := u.p.Up(u.cmd.Context(), req); err != nil {
		return fmt.Errorf("bringing up box: %w", explainRefusal(u.name, err))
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
		find := func(ctx context.Context) (*tailnet.Peer, error) { return findMachine(ctx, u.name, u.exclude) }

		peer, err := waitForSSH(u.cmd.Context(), u.cmd.ErrOrStderr(), timeout, u.log, find)

		// A box whose setup failed is up: its machine is recorded, so that
		// it can be looked into, and then 'up' fails, saying so.
		if errors.Is(err, errSetupFailed) {
			setupErr = fmt.Errorf("%w; 'codebox ssh %s' to look into it, and add --recreate to the command to "+
				"set it up afresh", err, u.name)
			err = nil
		}

		if err != nil {
			return explainUnreachable(u.name, err)
		}

		if err := recordMachine(u.dataDir, u.name, peer); err != nil {
			return err
		}

		host = peer.Address()
	}

	_, err := fmt.Fprintf(u.cmd.OutOrStdout(), "Name:     %s\nProvider: %s\nStatus:   %s\nHost:     %s\n",
		u.name, u.p.Name(), u.box.Status, dash(host))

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
func namesakes(ctx context.Context, name string, guard bool) ([]string, error) {
	st, err := readTailnet(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the tailnet, to tell the box's new machine from any other with its "+
			"hostname: %w; nothing was created", explainUnreachable(name, err))
	}

	peers := st.Namesakes(name)
	ids := make([]string, 0, len(peers))
	described := make([]string, 0, len(peers))

	for _, p := range peers {
		if p.ID == "" {
			return nil, fmt.Errorf("machine %s on the tailnet has the box's hostname, and reports no node ID, by "+
				"which to tell the box's new machine from it; nothing was created: remove it in the Tailscale "+
				"admin console, %s, if it is no box's", p.Name(), adminConsole)
		}

		ids = append(ids, p.ID)

		online := "offline"
		if p.Online {
			online = "online"
		}

		described = append(described, fmt.Sprintf("%s (%s, tags %v)", p.Name(), online, p.Tags))
	}

	if guard && len(peers) > 0 {
		return nil, fmt.Errorf("%w: %s. No provider searched has a box called %q: this is a box of an account "+
			"this machine has no credentials for, or a box deleted whose machine is still on the tailnet -- "+
			"remove it in the Tailscale admin console, %s. Add --new to the command to create the box all the same",
			errNamesake, strings.Join(described, ", "), name, adminConsole)
	}

	return ids, nil
}

// rejoin calls Up again for a box whose VM is not on the tailnet, as
// needsJoin, the provider's ErrNeedsJoin, says, with TAILSCALE_AUTHKEY to
// join it with. Nothing else of the request changes: the VM is kept.
func rejoin(
	ctx context.Context, p provider.Provider, req provider.Request, name string, needsJoin error, log *slog.Logger,
) error {
	key := os.Getenv("TAILSCALE_AUTHKEY")
	if key == "" {
		return fmt.Errorf("%w; set TAILSCALE_AUTHKEY to a pre-authorized auth key, and run the command "+
			"again: box %q keeps its VM, and joins the tailnet with the key", needsJoin, name)
	}

	log.Warn("the box is not on the tailnet; joining it again", "name", name)

	req.TailscaleAuthKey = provider.NewSecret(key)

	return p.Up(ctx, req)
}

// createInputs are the settings a box is created with.
type createInputs struct {
	authKey  string
	profile  string
	packages []string
}

// resolveCreateInputs determines and validates everything needed to create a
// box's VM, before anything is created or destroyed.
//
// prevProfile is the profile the box was created with, if it exists, which
// applies unless --profile chooses another, so a VM rebuilt without
// repeating the original flags is the same kind of box.
func resolveCreateInputs(cmd *cobra.Command, dataDir, prevProfile string, log *slog.Logger) (createInputs, error) {
	var in createInputs

	in.authKey = os.Getenv("TAILSCALE_AUTHKEY")
	if in.authKey == "" {
		return in, errors.New(
			"TAILSCALE_AUTHKEY is not set. A codebox joins your tailnet, and is reached over it alone: " +
				"set TAILSCALE_AUTHKEY to a pre-authorized, tagged auth key",
		)
	}

	// An explicit --profile= asks for none.
	in.profile = stringFlag(cmd, "profile")
	if !cmd.Flags().Changed("profile") {
		in.profile = prevProfile
	}

	if in.profile != "" {
		prof, err := profile.Load(dataDir, in.profile)
		if err != nil {
			return in, fmt.Errorf("loading profile: %w", err)
		}

		for _, pkg := range prof.Packages {
			if err := boxsetup.ValidatePackage(pkg); err != nil {
				return in, fmt.Errorf("profile %q: %w", in.profile, err)
			}
		}

		in.packages = prof.Packages

		log.Info("using box profile", "profile", in.profile, "packages", prof.Packages)
	}

	return in, nil
}

// createRequest assembles the provider request for creating the box's VM
// from in: the rendered cloud-init document, and the provider's own typed
// configuration. It records the box's profile in u.box.
func (u *upRun) createRequest(in createInputs) (provider.Request, error) {
	self, ok := u.p.(provider.SelfProvisioner)
	agent, hasAgent := u.p.(provider.GuestAgent)

	userData, err := cloudinit.Generate(cloudinit.Config{
		TailScaleAuth: in.authKey,
		ExtraPackages: in.packages,
		BoxName:       u.name,
		GuestAgent:    hasAgent && agent.UsesGuestAgent(),
		Unsent:        ok && self.ProvisionsBoxes(),
	}, u.log)
	if err != nil {
		return provider.Request{}, fmt.Errorf("generating cloud-init: %w", err)
	}

	u.box.Profile = in.profile

	return provider.Request{
		Box:              u.box,
		Config:           u.cfg,
		UserData:         provider.NewSecret(userData),
		TailscaleAuthKey: provider.NewSecret(in.authKey),
		ExtraPackages:    in.packages,
	}, nil
}
