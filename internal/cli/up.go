package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/profile"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/publicip"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/statesync"
)

func newUpCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "up <name>",
		Short: "Create or start a codebox",
		Long: "Create a codebox, or start an existing one.\n\n" +
			"Starting an existing box needs nothing but the provider's credentials: its\n" +
			"network mode, profile and settings were recorded when it was created.\n" +
			"--no-tailscale, --ssh-allow-cidr and --profile apply only when a box is\n" +
			"created; use --recreate to change them.\n\n" +
			"--recreate destroys the box's VM and boot disk and builds a new one with\n" +
			"fresh cloud-init configuration. It asks for confirmation; pass --yes in\n" +
			"scripts.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUp(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().String("provider", hetzner.Name,
		fmt.Sprintf("cloud provider to use (one of: %s)", strings.Join(reg.Names(), ", ")))
	cmd.Flags().Bool("no-tailscale", false,
		"provision without Tailscale; the box is reached over its public IP and the "+
			"firewall is scoped to this machine's address")
	cmd.Flags().String("ssh-allow-cidr", "",
		"source range permitted to reach SSH when --no-tailscale is used "+
			"(defaults to this machine's public address)")
	cmd.Flags().Bool("recreate", false, "destroy the box's VM and disk and recreate it with fresh cloud-init config")
	cmd.Flags().String("profile", "", "box profile name to load from ~/.codebox/profiles/<name>.yaml")

	if err := cmd.RegisterFlagCompletionFunc("provider", completeProviderNames(reg)); err != nil {
		panic(err) // Only fails if the flag is undefined, which is a programming error.
	}

	// Each provider contributes its own namespaced flags, so adding a
	// provider requires no changes here.
	registerProviderFlags(cmd, reg)

	addWaitFlag(cmd, "10m")
	addConfirmFlag(cmd)

	return cmd
}

// errAborted reports that the user declined a confirmation prompt.
var errAborted = errors.New("aborted")

// createOnlyFlags configure a box when it is created. Starting an existing
// box refuses them unless they ask for what it already has: applied to it,
// they would change only how codebox reaches the box -- probing one created
// without Tailscale over a tailnet, say -- and not the box itself.
var createOnlyFlags = []string{"no-tailscale", "ssh-allow-cidr", "profile"}

func runUp(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) (err error) {
	name := args[0]
	stateFile := state.Path(datadir.BoxDir(dataDir, name))

	// Parsed first: a mistyped --wait must fail before anything is created
	// or, with --recreate, destroyed.
	wait, err := waitTimeout(cmd)
	if err != nil {
		return err
	}

	// Serialize concurrent codebox operations on this box. Without the lock
	// two `up` runs both observe "no state", both create a VM, and the second
	// Save overwrites the first box's resource IDs, orphaning a billed
	// instance that codebox can no longer see or delete.
	release, err := lockBoxToChange(dataDir, name, log)
	if err != nil {
		return err
	}

	// The lock is released early, before waiting for SSH.
	defer release()

	recreate := boolFlag(cmd, "recreate")

	st, err := loadExistingBox(dataDir, name)
	if err != nil {
		return err
	}

	var (
		p        provider.Provider
		req      provider.Request
		creating = true
	)

	switch {
	case st == nil || st.Status == state.StatusDeleted:
		p, st, req, err = prepareNewBox(cmd, reg, dataDir, name, st, log)

	case recreate:
		p, req, err = prepareRecreate(cmd, reg, dataDir, stateFile, st, log)

	default:
		creating = false
		p, req, err = prepareResume(cmd, reg, dataDir, st)
	}

	// The user declined, and confirm said so.
	if errors.Is(err, errAborted) {
		return nil
	}

	if err != nil {
		return err
	}

	// Record the intent to create cloud resources *before* calling the
	// provider, so a box that fails partway is still named in local state.
	// A resume leaves the status alone: a failed start must not make a
	// running box look mid-provision, which 'ssh' then refuses.
	if creating {
		if err := startCreate(dataDir, stateFile, st, log); err != nil {
			return err
		}
	}

	// The provider records each resource identifier into req.Box as soon as
	// that resource exists, so persist on every exit path -- including a
	// mid-creation failure or a canceled context. Without this, an interrupt
	// between creating the server and returning leaves a running, billed VM
	// with no local record of it.
	//
	// Registered after the release defer so that, running last-in-first-out,
	// the save completes while the box lock is still held. A failed save is
	// returned: the command must not report success when its record of the
	// box's resources was not written.
	persisted := false

	defer func() {
		if persisted {
			return
		}

		// st, not req.Box: providers record into the same box, and req is
		// reassigned below, to an empty request if building it fails.
		if saveErr := state.Save(stateFile, st, log); saveErr != nil {
			log.Error("could not persist box state; cloud resources may be unrecorded",
				"name", name, "error", saveErr)

			if err == nil {
				err = fmt.Errorf("saving box state: %w", saveErr)
			}
		}
	}()

	// The provider saves the box through this as soon as it records what it
	// creates, before creating anything more: a forced exit (SIGKILL) runs
	// no deferred save, and a later 'rm' must find what was made, in the
	// account it was made in. The box's lock is held until Up returns.
	checkpoint := func() error { return state.Save(stateFile, st, log) }
	req.Checkpoint = checkpoint

	log.Info("calling provider.Up", "provider", st.Provider, "name", name)

	err = p.Up(cmd.Context(), req)

	if errors.Is(err, provider.ErrNeedsJoin) {
		err = rejoin(cmd.Context(), p, req, name, err, log)
	}

	if errors.Is(err, provider.ErrNeedsCreate) {
		log.Warn("the box has no VM to start; creating a new one", "name", name)

		in, inErr := resolveCreateInputs(cmd, p, dataDir, st, log)
		if inErr != nil {
			return fmt.Errorf("the VM of %s no longer exists and must be recreated: %w", name, inErr)
		}

		createReq, buildErr := buildCreateRequest(cmd, p, st, dataDir, in, log)
		if buildErr != nil {
			return buildErr
		}

		req = createReq
		req.Checkpoint = checkpoint

		if err := startCreate(dataDir, stateFile, st, log); err != nil {
			return err
		}

		err = p.Up(cmd.Context(), req)
	}

	if err != nil {
		return fmt.Errorf("bringing up box: %w", explainRefusal(name, err))
	}

	// Persist and release the lock before waiting for SSH, which can take
	// minutes; finishUp re-takes it only to record what it learns.
	if err := state.Save(stateFile, st, log); err != nil {
		return fmt.Errorf("saving box state: %w", err)
	}

	persisted = true

	release()

	return finishUp(cmd, st, dataDir, name, wait, setUpByCloudInit(reg, st), log)
}

// rejoin calls Up again for a box whose VM is not on the tailnet, as
// needsJoin, the provider's ErrNeedsJoin, says, with TAILSCALE_AUTHKEY to
// join it with. Nothing else of the request changes: the VM is kept, and so
// is its pinned host key.
func rejoin(
	ctx context.Context, p provider.Provider, req provider.Request, name string, needsJoin error, log *slog.Logger,
) error {
	key := os.Getenv("TAILSCALE_AUTHKEY")
	if key == "" {
		return fmt.Errorf("%w; set TAILSCALE_AUTHKEY to a pre-authorized auth key, and run 'codebox up %s' "+
			"again: the box keeps its VM, and joins the tailnet with the key", needsJoin, name)
	}

	log.Warn("the box is not on the tailnet; joining it again", "name", name)

	req.TailscaleAuthKey = provider.NewSecret(key)

	return p.Up(ctx, req)
}

// startCreate records that a box's VM is about to be created, before the
// provider is asked to: the box is marked provisioning, so one whose create
// fails partway is visibly not ready, and the host key pinned for its last
// VM is forgotten.
//
// The box's --ttl grants are cleared too. Creating the VM rewrites codebox's
// SSH rule to admit only what the VM is created with, which takes over every
// range a grant holds -- as soon as the create starts, whether or not it
// then succeeds. A grant's record left behind would have its command revoke
// what the create made permanent.
func startCreate(dataDir, stateFile string, st *state.Box, log *slog.Logger) error {
	st.SetProvisioning()
	st.TTLGrants = nil

	if err := state.Save(stateFile, st, log); err != nil {
		return fmt.Errorf("recording provisioning state: %w", err)
	}

	return resetHostKey(dataDir, st.Name)
}

// loadExistingBox returns a box's state, or nil if it has none. A state file
// that cannot be read is an error, not "no such box": treating it as a new
// box would create a second, orphaned VM.
func loadExistingBox(dataDir, name string) (*state.Box, error) {
	st, err := loadBoxByName(dataDir, name)
	if errors.Is(err, errNoSuchBox) {
		return nil, nil
	}

	return st, err
}

// resetHostKey forgets the host key pinned for a box that is about to get a
// new VM, whose key is its own: a new box, one deleted with 'rm
// --keep-local', one rebuilt with --recreate once its old VM is destroyed,
// or one whose VM was deleted outside codebox. The caller holds the box's
// lock.
func resetHostKey(dataDir, name string) error {
	return hostkey.Reset(datadir.SSHDir(dataDir, name))
}

// createInputs are the settings a box is created with.
type createInputs struct {
	network    string
	authKey    string
	allowedSSH []string
	profile    string
	packages   []string

	// sshAllowCIDR is the range chosen with --ssh-allow-cidr, now or when
	// the box was created, to be recorded with the box; "" if detected.
	sshAllowCIDR string
}

// resolveCreateInputs determines and validates everything needed to create a
// box's VM with p, before anything is created or destroyed.
//
// prev is the box's existing state, if any. Its network mode and profile
// apply unless the flags choose otherwise, so a VM rebuilt without repeating
// the original flags is the same kind of box.
func resolveCreateInputs(
	cmd *cobra.Command, p provider.Provider, dataDir string, prev *state.Box, log *slog.Logger,
) (createInputs, error) {
	var in createInputs

	switch {
	case cmd.Flags().Changed("no-tailscale"):
		in.network = state.NetworkTailscale
		if boolFlag(cmd, "no-tailscale") {
			in.network = state.NetworkPublic
		}
	case prev != nil && prev.Network != "":
		in.network = prev.Network
	default:
		in.network = state.NetworkTailscale
	}

	switch in.network {
	case state.NetworkPublic:
		// A box reached over its public address relies on its firewall
		// admitting only the chosen source.
		if _, ok := p.(provider.FirewallStore); !ok {
			return in, fmt.Errorf("%s gives a box no public address, so it cannot be created with "+
				"--no-tailscale: %w; its boxes are reached only over the tailnet", p.Name(), errNoFirewall)
		}

		// Without a tailnet the box is only reachable over its public
		// address, so the firewall is scoped to a single source rather than
		// left open.
		cidr, chosen, err := resolveBootstrapCIDR(cmd, prev)
		if err != nil {
			return in, err
		}

		// The same rule as 'firewall allow': opening a box to an entire
		// address family is as consequential as deleting one.
		if provider.CoversEverything(cidr) {
			ok, err := confirm(cmd, fmt.Sprintf(
				"Create the VM with SSH open to the entire internet (%s)?", cidr))
			if err != nil {
				return in, err
			}

			if !ok {
				return in, errAborted
			}
		}

		in.allowedSSH = []string{cidr}

		if chosen {
			in.sshAllowCIDR = cidr
		}

		log.Warn("provisioning without Tailscale; SSH will be reachable from the public internet",
			"allowed_from", cidr)

	default:
		if cmd.Flags().Changed("ssh-allow-cidr") {
			return in, errors.New("--ssh-allow-cidr applies only to boxes created with --no-tailscale")
		}

		in.authKey = os.Getenv("TAILSCALE_AUTHKEY")
		if in.authKey == "" {
			return in, errors.New(
				"TAILSCALE_AUTHKEY is not set. Codeboxes join a tailnet so their SSH port " +
					"never has to be exposed to the internet: set TAILSCALE_AUTHKEY to a " +
					"pre-authorized auth key, or pass --no-tailscale to create a box " +
					"reachable over its public address instead",
			)
		}
	}

	in.profile = stringFlag(cmd, "profile")
	if in.profile == "" && prev != nil {
		in.profile = prev.Profile
	}

	if in.profile != "" {
		// One name, one file: "./py" is not to get past py being blocked.
		if err := profile.ValidateName(in.profile); err != nil {
			return in, err
		}

		blocked, err := statesync.ProfileBlocked(dataDir, in.profile)
		if err != nil {
			return in, err
		}

		if blocked {
			return in, fmt.Errorf("profile %q is %w: it was changed differently on two machines; 'codebox state "+
				"resolve profile:%s <version>' chooses one", in.profile, errBlocked, in.profile)
		}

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

// buildCreateRequest assembles the provider request for creating a box's VM:
// the rendered cloud-init document, the provider's own typed configuration,
// and the key material it needs. It records the box's network mode and
// profile in st.
func buildCreateRequest(
	cmd *cobra.Command, p provider.Provider, st *state.Box, dataDir string, in createInputs, log *slog.Logger,
) (provider.Request, error) {
	pubKey, keyID, err := boxKey(dataDir, st.Name)
	if err != nil {
		return provider.Request{}, err
	}

	// How the new VM is reached over SSH: a tailnet box of a provider that
	// runs Tailscale SSH with it, and every other with its key, on sshd.
	tailscaleSSH := in.network == state.NetworkTailscale && usesTailscaleSSH(p)

	// A VM reached with its key trusts pubKey alone: without the private key
	// that pairs with it, nothing could log in to it. One reached with
	// Tailscale SSH is logged in to with no key -- but for at its public
	// address, if its provider gives it one: the break-glass path.
	keyErr := checkPrivateKeyFor(datadir.SSHDir(dataDir, st.Name), pubKey)

	_, public := p.(provider.FirewallStore)

	switch {
	case keyErr == nil:
	case !tailscaleSSH && errors.Is(keyErr, fs.ErrNotExist) && statesync.Shared(dataDir):
		return provider.Request{}, fmt.Errorf("creating a VM for box %q, which is reached with its key: %w; its "+
			"private key stays on the machine that created the box, which can create its VM", st.Name, keyErr)
	case !tailscaleSSH:
		return provider.Request{}, fmt.Errorf("creating a VM for box %q: %w", st.Name, keyErr)
	case public:
		log.Warn("the box will be reached over the tailnet, but not on its public address, should the tailnet "+
			"be unavailable: that takes its private key, which this machine does not have",
			"name", st.Name, "error", keyErr)
	}

	self, ok := p.(provider.SelfProvisioner)

	userData, err := cloudinit.Generate(cloudinit.Config{
		SSHPubKey:     pubKey,
		TailScaleAuth: in.authKey,
		ExtraPackages: in.packages,
		BoxName:       st.Name,
		TailscaleSSH:  tailscaleSSH,
		Unsent:        ok && self.ProvisionsBoxes(),
	}, log)
	if err != nil {
		return provider.Request{}, fmt.Errorf("generating cloud-init: %w", err)
	}

	cfg, err := p.ParseConfig(cmd.Flags())
	if err != nil {
		return provider.Request{}, err
	}

	req := provider.Request{
		Box:              st,
		Config:           cfg,
		SSHPublicKey:     pubKey,
		KeyID:            keyID,
		UserData:         provider.NewSecret(userData),
		TailscaleAuthKey: provider.NewSecret(in.authKey),
		ExtraPackages:    in.packages,
		AllowedSSHCIDRs:  in.allowedSSH,
	}

	st.Network = in.network
	st.Profile = in.profile
	st.SSHAllowCIDR = in.sshAllowCIDR

	wasTailscaleSSH := st.TailscaleSSH
	st.TailscaleSSH = tailscaleSSH

	switch {
	case st.TailscaleSSH:
		st.SSHPort = state.TailscaleSSHPort
	case wasTailscaleSSH:
		st.SSHPort = state.DefaultSSHPort
	}

	// A new VM is a new machine on the tailnet, which may be given a
	// different name than its predecessor; it is resolved afresh.
	st.TailscaleHost = ""

	return req, nil
}

// usesTailscaleSSH reports whether the tailnet boxes of p are reached with
// Tailscale SSH.
func usesTailscaleSSH(p provider.Provider) bool {
	t, ok := p.(provider.TailscaleSSH)

	return ok && t.UsesTailscaleSSH()
}

// prepareNewBox validates everything needed to create a box, then creates
// its directory and key pair. prev is the state of a box whose cloud
// resources were deleted but whose local state was kept, or nil.
//
// Every input is checked before anything is written, and a directory this
// call created is removed again if a later step fails, so a mistyped profile
// or a missing auth key leaves no half-made box behind.
func prepareNewBox(
	cmd *cobra.Command, reg *provider.Registry, dataDir, name string, prev *state.Box, log *slog.Logger,
) (_ provider.Provider, _ *state.Box, _ provider.Request, err error) {
	providerName := stringFlag(cmd, "provider")
	if prev != nil && !cmd.Flags().Changed("provider") {
		providerName = prev.Provider
	}

	p, err := reg.Get(providerName)
	if err != nil {
		return nil, nil, provider.Request{}, err
	}

	in, err := resolveCreateInputs(cmd, p, dataDir, prev, log)
	if err != nil {
		return nil, nil, provider.Request{}, err
	}

	boxDir := datadir.BoxDir(dataDir, name)

	_, statErr := os.Stat(boxDir)
	createdDir := errors.Is(statErr, fs.ErrNotExist)

	defer func() {
		if err != nil && createdDir {
			if rmErr := datadir.RemoveBoxDir(dataDir, name); rmErr != nil {
				log.Warn("could not remove the directory of a box that was not created", "error", rmErr)
			}
		}
	}()

	log.Info("creating new box", "name", name, "provider", providerName)

	if err := datadir.EnsureBoxDir(dataDir, name); err != nil {
		return nil, nil, provider.Request{}, fmt.Errorf("creating box directory: %w", err)
	}

	if err := ensureKeyPair(dataDir, name, log); err != nil {
		return nil, nil, provider.Request{}, err
	}

	now := time.Now()

	st := &state.Box{
		Name:      name,
		Provider:  providerName,
		Status:    state.StatusUnknown,
		SSHPort:   state.DefaultSSHPort,
		CreatedAt: now,
		UpdatedAt: now,
	}

	req, err := buildCreateRequest(cmd, p, st, dataDir, in, log)
	if err != nil {
		return nil, nil, provider.Request{}, err
	}

	return p, st, req, nil
}

// ensureKeyPair makes sure the box name has a key pair, generating one if it
// has none.
//
// The public key of a box whose state is shared is never replaced: another
// machine's, that created the box, it identifies the box's cloud resources
// (see provider.KeyID), and pairs with the private key that machine keeps.
// A box with it alone is created all the same, reached with Tailscale SSH,
// which takes no key; buildCreateRequest refuses any other.
func ensureKeyPair(dataDir, name string, log *slog.Logger) error {
	sshDir := datadir.SSHDir(dataDir, name)

	if statesync.Shared(dataDir) {
		_, pubErr := os.Stat(sshkey.PublicKeyPath(sshDir))
		_, privErr := os.Stat(sshkey.PrivateKeyPath(sshDir))

		if pubErr == nil && errors.Is(privErr, fs.ErrNotExist) {
			log.Debug("keeping the box's shared public key, whose private key is on another machine", "name", name)

			return nil
		}
	}

	if err := sshkey.Generate(sshDir, log); err != nil {
		return fmt.Errorf("generating SSH key: %w", err)
	}

	return nil
}

// prepareRecreate validates and builds the request for a new VM, asks for
// confirmation, and only then destroys the box's existing VM and disk.
//
// A typo in --profile or a missing TAILSCALE_AUTHKEY thus fails before
// anything on the disk is lost.
func prepareRecreate(
	cmd *cobra.Command, reg *provider.Registry, dataDir, stateFile string, st *state.Box, log *slog.Logger,
) (provider.Provider, provider.Request, error) {
	p, err := reg.Get(st.Provider)
	if err != nil {
		return nil, provider.Request{}, fmt.Errorf("getting provider: %w", err)
	}

	if err := requireSameProvider(cmd, st, "; --recreate cannot move it to another provider"); err != nil {
		return nil, provider.Request{}, err
	}

	in, err := resolveCreateInputs(cmd, p, dataDir, st, log)
	if err != nil {
		return nil, provider.Request{}, err
	}

	// buildCreateRequest updates st for the new VM; a DestroyVM that fails
	// puts the box's settings back as they are now.
	prevState := *st

	req, err := buildCreateRequest(cmd, p, st, dataDir, in, log)
	if err != nil {
		return nil, provider.Request{}, fmt.Errorf("recreate: %w; nothing was destroyed", err)
	}

	// The rest of what the new VM needs, checked while the old one still
	// exists -- buildCreateRequest has checked the key pair that will reach
	// it -- is whatever the provider can tell up front about a request it
	// would otherwise refuse only once the VM is gone.
	if err := p.CheckRebuild(cmd.Context(), req); err != nil {
		return nil, provider.Request{}, fmt.Errorf("recreate: %w; nothing was destroyed", explainRefusal(st.Name, err))
	}

	ok, err := confirm(cmd, fmt.Sprintf(
		"Recreate codebox %q? Its VM and boot disk will be destroyed, with anything on them "+
			"that is not saved elsewhere.", st.Name))
	if err != nil {
		return nil, provider.Request{}, err
	}

	if !ok {
		return nil, provider.Request{}, errAborted
	}

	log.Info("recreate: deleting VM", "name", st.Name)

	destroyErr := p.DestroyVM(cmd.Context(), req)

	// None of the box's recorded resources exist, so there is no VM to
	// destroy. The user was told so by every other command, with --recreate
	// as the deliberate way to create the box afresh.
	if errors.Is(destroyErr, provider.ErrNothingFound) {
		log.Warn("none of the box's recorded cloud resources exist; creating the box afresh",
			"name", st.Name, "error", destroyErr)

		destroyErr = nil
	}

	// A failed DestroyVM leaves the old VM in place, reached as it was: of
	// what this call changed, only the provider's record of what it deleted
	// is kept, not the settings meant for the replacement.
	if destroyErr != nil {
		st.Network, st.Profile = prevState.Network, prevState.Profile
		st.SSHAllowCIDR, st.TailscaleHost = prevState.SSHAllowCIDR, prevState.TailscaleHost
		st.TailscaleSSH, st.SSHPort = prevState.TailscaleSSH, prevState.SSHPort
	}

	// DestroyVM clears the identifiers of what it deleted, even on failure.
	if err := state.Save(stateFile, st, log); err != nil {
		return nil, provider.Request{}, errors.Join(destroyErr, fmt.Errorf("recreate: saving state: %w", err))
	}

	if destroyErr != nil {
		return nil, provider.Request{}, fmt.Errorf("recreate: deleting VM: %w", explainRefusal(st.Name, destroyErr))
	}

	return p, req, nil
}

// checkPrivateKeyFor verifies that the box's private key, in sshDir, is
// there, parses, and pairs with pub, the public key a VM created for the box
// will trust.
func checkPrivateKeyFor(sshDir, pub string) error {
	privPEM, err := os.ReadFile(sshkey.PrivateKeyPath(sshDir))
	if err != nil {
		return fmt.Errorf("reading the box's private key: %w", err)
	}

	signer, err := ssh.ParsePrivateKey(privPEM)
	if err != nil {
		return fmt.Errorf("the box's private key is not usable: %w", err)
	}

	// The keys themselves are compared, not their text: the public key's
	// may carry a comment, after a space or a tab.
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		return fmt.Errorf("the box's public key is not usable: %w", err)
	}

	if !bytes.Equal(key.Marshal(), signer.PublicKey().Marshal()) {
		return fmt.Errorf("the box's public key %s does not match its private key",
			sshkey.PublicKeyPath(sshDir))
	}

	return nil
}

// requireSameProvider rejects an explicit --provider that differs from the
// existing box's provider.
func requireSameProvider(cmd *cobra.Command, st *state.Box, hint string) error {
	if !cmd.Flags().Changed("provider") {
		return nil
	}

	if want := stringFlag(cmd, "provider"); want != st.Provider {
		return fmt.Errorf("box %q is a %s box, not %s%s", st.Name, st.Provider, want, hint)
	}

	return nil
}

// prepareResume builds the request for starting an existing box. It needs no
// auth key, profile or cloud-init: those apply only to creating a VM, and a
// provider that finds the VM gone asks for them with ErrNeedsCreate.
func prepareResume(
	cmd *cobra.Command, reg *provider.Registry, dataDir string, st *state.Box,
) (provider.Provider, provider.Request, error) {
	for _, flag := range createOnlyFlags {
		if !cmd.Flags().Changed(flag) {
			continue
		}

		same, err := matchesCreateSetting(cmd, st, flag)
		if err != nil {
			return nil, provider.Request{}, err
		}

		if !same {
			return nil, provider.Request{}, fmt.Errorf(
				"--%s applies only when a box is created, and %q already exists with a different setting; "+
					"run 'codebox up %s --recreate --%s ...' to rebuild it with new settings",
				flag, st.Name, st.Name, flag)
		}
	}

	if err := requireSameProvider(cmd, st, ""); err != nil {
		return nil, provider.Request{}, err
	}

	p, cfg, err := boxProvider(cmd, reg, st)
	if err != nil {
		return nil, provider.Request{}, err
	}

	req, err := existingBoxRequest(dataDir, st, cfg)
	if err != nil {
		return nil, provider.Request{}, err
	}

	return p, req, nil
}

// matchesCreateSetting reports whether a create-only flag asks for what the
// box was created with.
//
// Such a flag changes nothing on an existing box, so it is accepted: the same
// 'up --no-tailscale' can be re-run after a create that failed partway.
func matchesCreateSetting(cmd *cobra.Command, st *state.Box, flag string) (bool, error) {
	switch flag {
	case "no-tailscale":
		return boolFlag(cmd, flag) == (st.Network == state.NetworkPublic), nil

	case "ssh-allow-cidr":
		cidr, err := provider.NormalizeCIDR(stringFlag(cmd, flag))
		if err != nil {
			return false, err
		}

		return st.Network == state.NetworkPublic && cidr == st.SSHAllowCIDR, nil

	default: // "profile"
		return stringFlag(cmd, flag) == st.Profile, nil
	}
}

// finishUp waits up to timeout for SSH, records where the box was reached and
// the host key it presented if none was pinned, refreshes the host alias, and
// prints a summary.
//
// It runs without the box lock: the wait can take minutes, and holding the
// lock would block every other command on the box -- including 'firewall
// allow', the way in when the tailnet is the problem. The lock is taken again
// only to record the result.
func finishUp(
	cmd *cobra.Command, st *state.Box, dataDir, name string, timeout time.Duration, cloudInit bool, log *slog.Logger,
) error {
	// The box as this 'up' left it, to tell whether it is still the same VM
	// once the wait is over.
	broughtUp := *st

	var (
		addr     string
		hostKey  ssh.PublicKey
		setupErr error
	)

	if timeout > 0 {
		if !st.HasHost() {
			return fmt.Errorf("box %s is up but has no reachable address: the provider reported no "+
				"public IP; re-run with --verbose, or pass --wait 0 to skip the readiness check", name)
		}

		sshDir := datadir.SSHDir(dataDir, name)
		hostKeys := hostkey.NewVerifier(sshDir, name)

		reached, err := waitForSSH(cmd.Context(), cmd.ErrOrStderr(), sshkey.PrivateKeyPath(sshDir), hostKeys,
			sshconfig.BoxAccess(st), cloudInit, timeout, log,
			func(ctx context.Context) (string, error) { return boxAddress(ctx, st, log) })

		// A box whose setup failed is up: what was learned of it is
		// recorded, and its key pinned, so that it can be looked into,
		// and then 'up' fails, saying so.
		if errors.Is(err, errSetupFailed) {
			setupErr = fmt.Errorf("%w; 'codebox ssh %s' to look into it, and 'codebox up %s --recreate' to set "+
				"it up afresh", err, name, name)
			err = nil
		}

		if err != nil {
			// The recorded tailnet name is kept: without it, later commands
			// fall back to the public IP, which the box's firewall denies.
			return explainUnreachable(st, err)
		}

		addr, hostKey = reached, hostKeys.Unpinned()
	}

	switch err := recordReachable(dataDir, &broughtUp, addr, hostKey, log); {
	case errors.Is(err, hostkey.ErrMismatch), errors.Is(err, errNotPinned):
		return err

	// What was reached is a VM the box no longer has: where it was reached
	// is reported nowhere, not even below.
	case errors.Is(err, errVMChanged):
		if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "%s was deleted, stopped or rebuilt while waiting for SSH; "+
			"where it was reached is not recorded.\n", name); err != nil {
			return err
		}

		addr = ""

	case err != nil:
		log.Warn("could not record where the box was reached", "name", name, "error", err)
	}

	if addr != "" && st.Network == state.NetworkTailscale {
		st.TailscaleHost = addr
	}

	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Name:     %s\nProvider: %s\nStatus:   %s\nHost:     %s\nSSH Port: %d\n",
		st.Name, st.Provider, st.Status, dash(st.Host()), st.SSHPort)

	return errors.Join(err, setupErr)
}

// recordReachable records addr, where a tailnet box was reached ("" if it
// was not probed), pins hostKey, the key it presented there, if it is not nil,
// and points the box's entry in codebox's ssh_config at it.
//
// It works under the box lock, on freshly loaded state. The lock was
// released while waiting for SSH, and another command may have deleted the
// box, stopped it or rebuilt its VM meanwhile; what this 'up' learned is then
// about a VM that is gone. So it is recorded only if the box still has the
// VM broughtUp describes, and otherwise errVMChanged is returned. A key that
// cannot be pinned is an errNotPinned, which fails 'up'.
func recordReachable(dataDir string, broughtUp *state.Box, addr string, hostKey ssh.PublicKey, log *slog.Logger) error {
	name := broughtUp.Name

	// notPinned explains err, if it kept hostKey from being pinned.
	notPinned := func(err error) error {
		if hostKey == nil {
			return err
		}

		return notPinnedError(dataDir, name, err)
	}

	// The box was reached, so where is worth recording even if the command
	// is interrupted now: the wait for the lock has a deadline of its own.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	release, err := lockBoxWait(ctx, dataDir, name, log)
	if err != nil {
		return notPinned(err)
	}

	defer release()

	st, err := state.LoadBox(dataDir, name)

	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errVMChanged

	case err != nil:
		return notPinned(err)

	case !sameVM(st, broughtUp):
		return errVMChanged
	}

	// First: if another key was pinned meanwhile, by ssh in another
	// terminal, whatever answered is not to be pointed at.
	if hostKey != nil {
		if err := pinHostKey(dataDir, name, hostKey, log); err != nil {
			return err
		}
	}

	if addr != "" && st.Network == state.NetworkTailscale && addr != st.TailscaleHost {
		st.TailscaleHost = addr

		if err := state.Save(state.Path(datadir.BoxDir(dataDir, name)), st, log); err != nil {
			return fmt.Errorf("recording the box's tailnet name: %w", err)
		}
	}

	if !st.HasHost() {
		return nil
	}

	// Without the key, the entry has only the friendly alias.
	_, keyID, err := boxKey(dataDir, name)
	if err != nil {
		log.Warn("could not read the box's key; its SSH config entry has no alias for file sync",
			"name", name, "error", err)
	}

	if err := sshconfig.WriteBoxEntry(dataDir, name, keyID, st.Host(), sshconfig.BoxAccess(st)); err != nil {
		return fmt.Errorf("updating the SSH config entry: %w", err)
	}

	return nil
}

// resolveBootstrapCIDR determines which source range may reach a box created
// with --no-tailscale.
//
// A range chosen with --ssh-allow-cidr, now or when the box was created, is
// used as is, and reported as chosen so it is recorded; otherwise this
// machine's address is detected. A rebuilt VM thus keeps the range its box
// was created for.
func resolveBootstrapCIDR(cmd *cobra.Command, prev *state.Box) (cidr string, chosen bool, err error) {
	if explicit := stringFlag(cmd, "ssh-allow-cidr"); explicit != "" {
		cidr, err = provider.NormalizeCIDR(explicit)

		return cidr, err == nil, err
	}

	if prev != nil && prev.SSHAllowCIDR != "" {
		return prev.SSHAllowCIDR, true, nil
	}

	addr, err := publicip.Detect(cmd.Context())
	if err != nil {
		return "", false, fmt.Errorf("%w; pass --ssh-allow-cidr explicitly to choose which range may reach the box", err)
	}

	cidr, err = provider.NormalizeCIDR(addr.String())

	return cidr, false, err
}
