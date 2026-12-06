package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/profile"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/publicip"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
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

	addWaitFlag(cmd, "5m")
	addConfirmFlag(cmd)

	return cmd
}

// errAborted reports that the user declined a confirmation prompt.
var errAborted = errors.New("aborted")

// createOnlyFlags configure a box when it is created. Passing them when
// starting an existing box used to silently change how codebox tried to reach
// it -- a box created without Tailscale was suddenly probed over a tailnet it
// had never joined -- so they are refused there instead.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var createOnlyFlags = []string{"no-tailscale", "ssh-allow-cidr", "profile"}

func runUp(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) (err error) {
	name := args[0]
	stateFile := state.Path(datadir.BoxDir(dataDir, name))

	// Serialise concurrent codebox operations on this box. Without the lock
	// two `up` runs both observe "no state", both create a VM, and the second
	// Save overwrites the first box's resource IDs, orphaning a billed
	// instance that codebox can no longer see or delete.
	unlock, err := state.LockBox(dataDir, name)
	if err != nil {
		return err
	}

	// The lock is released early, before waiting for SSH, so the deferred
	// release must cope with having nothing left to do.
	release := func() {
		if unlock == nil {
			return
		}

		if err := unlock(); err != nil {
			log.Warn("releasing box lock", "error", err)
		}

		unlock = nil
	}

	defer release()

	recreate, err := getBoolFlag(cmd, "recreate")
	if err != nil {
		return err
	}

	st, err := loadExistingBox(stateFile, name)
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
		p, req, err = prepareResume(cmd, reg, st)
	}

	if errors.Is(err, errAborted) {
		_, err := fmt.Fprintln(cmd.ErrOrStderr(), "Aborted.")

		return err
	}

	if err != nil {
		return err
	}

	// Record the intent to create cloud resources *before* calling the
	// provider, so a box that fails partway is still named in local state.
	// A resume leaves the status alone: a failed start must not make a
	// running box look mid-provision, which 'ssh' then refuses.
	if creating {
		st.SetProvisioning()

		if err := state.Save(stateFile, st, log); err != nil {
			return fmt.Errorf("recording provisioning state: %w", err)
		}
	}

	// The provider records each resource identifier into req.Box as soon as
	// that resource exists, so persist on every exit path -- including a
	// mid-creation failure or a cancelled context. Without this, an interrupt
	// between creating the server and returning leaves a running, billed VM
	// with no local record of it.
	//
	// Registered after the unlock defer so that, running last-in-first-out,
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

	log.Info("calling provider.Up", "provider", st.Provider, "name", name)

	err = p.Up(cmd.Context(), req)

	if errors.Is(err, provider.ErrNeedsCreate) {
		log.Warn("the box has no VM to start; creating a new one", "name", name)

		in, inErr := resolveCreateInputs(cmd, dataDir, st, log)
		if inErr != nil {
			return fmt.Errorf("the VM of %s no longer exists and must be recreated: %w", name, inErr)
		}

		createReq, buildErr := buildCreateRequest(cmd, p, st, dataDir, in, log)
		if buildErr != nil {
			return buildErr
		}

		req = createReq

		st.SetProvisioning()

		if err := state.Save(stateFile, st, log); err != nil {
			return fmt.Errorf("recording provisioning state: %w", err)
		}

		err = p.Up(cmd.Context(), req)
	}

	if err != nil {
		return fmt.Errorf("bringing up box: %w", err)
	}

	// Persist and release the lock before waiting for SSH, which can take
	// minutes; finishUp re-takes it only to record what it learns.
	if err := state.Save(stateFile, st, log); err != nil {
		return fmt.Errorf("saving box state: %w", err)
	}

	persisted = true

	release()

	return finishUp(cmd, st, dataDir, name, log)
}

// loadExistingBox returns a box's state, or nil if it has none.
func loadExistingBox(stateFile, name string) (*state.Box, error) {
	st, err := state.Load(stateFile)

	switch {
	case err == nil:
		return st, nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	default:
		// A permissions or I/O error must not be mistaken for "no such box":
		// treating it as a new box would create a second, orphaned VM.
		return nil, fmt.Errorf("loading state for %q: %w", name, err)
	}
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
// box's VM, before anything is created or destroyed.
//
// prev is the box's existing state, if any. Its network mode and profile
// apply unless the flags choose otherwise, so a VM rebuilt without repeating
// the original flags is the same kind of box.
func resolveCreateInputs(cmd *cobra.Command, dataDir string, prev *state.Box, log *slog.Logger) (createInputs, error) {
	var in createInputs

	noTailscale, err := getBoolFlag(cmd, "no-tailscale")
	if err != nil {
		return in, err
	}

	switch {
	case cmd.Flags().Changed("no-tailscale"):
		in.network = state.NetworkTailscale
		if noTailscale {
			in.network = state.NetworkPublic
		}
	case prev != nil && prev.Network != "":
		in.network = prev.Network
	default:
		in.network = state.NetworkTailscale
	}

	switch in.network {
	case state.NetworkPublic:
		// Without a tailnet the box is only reachable over its public
		// address, so the firewall is scoped to a single source rather than
		// left open.
		cidr, chosen, err := resolveBootstrapCIDR(cmd, prev)
		if err != nil {
			return in, err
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

		if err := cloudinit.ValidateAuthKey(in.authKey); err != nil {
			return in, err
		}
	}

	in.profile, err = getFlag(cmd, "profile")
	if err != nil {
		return in, err
	}

	if in.profile == "" && prev != nil {
		in.profile = prev.Profile
	}

	if in.profile != "" {
		prof, err := profile.Load(dataDir, in.profile)
		if err != nil {
			return in, fmt.Errorf("loading profile: %w", err)
		}

		for _, pkg := range prof.Packages {
			if err := cloudinit.ValidatePackage(pkg); err != nil {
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
	sshDir := datadir.SSHDir(dataDir, st.Name)

	pubKey, err := sshkey.ReadPublicKey(sshDir)
	if err != nil {
		return provider.Request{}, fmt.Errorf("reading public key: %w", err)
	}

	userData, err := cloudinit.Generate(cloudinit.Config{
		SSHPubKey:     pubKey,
		TailScaleAuth: in.authKey,
		ExtraPackages: in.packages,
		BoxName:       st.Name,
	}, log)
	if err != nil {
		return provider.Request{}, fmt.Errorf("generating cloud-init: %w", err)
	}

	cfg, err := p.ParseConfig(cmd.Flags())
	if err != nil {
		return provider.Request{}, err
	}

	req := provider.Request{
		Box:             st,
		Config:          cfg,
		SSHPublicKey:    pubKey,
		UserData:        provider.NewSecret(userData),
		AllowedSSHCIDRs: in.allowedSSH,
	}

	// Only read the private key for providers that escrow it.
	if e, ok := p.(provider.KeyEscrower); ok && e.EscrowsPrivateKey() {
		privKeyData, err := os.ReadFile(sshkey.PrivateKeyPath(sshDir))
		if err != nil {
			return provider.Request{}, fmt.Errorf("reading private key for escrow: %w", err)
		}

		req.SSHPrivateKey = provider.NewSecret(string(privKeyData))
	}

	st.Network = in.network
	st.Profile = in.profile
	st.SSHAllowCIDR = in.sshAllowCIDR

	// A new VM is a new machine on the tailnet, which may be given a
	// different name than its predecessor; it is resolved afresh.
	st.TailscaleHost = ""

	return req, nil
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
	providerName, err := getFlag(cmd, "provider")
	if err != nil {
		return nil, nil, provider.Request{}, err
	}

	if prev != nil && !cmd.Flags().Changed("provider") {
		providerName = prev.Provider
	}

	p, err := reg.Get(providerName)
	if err != nil {
		return nil, nil, provider.Request{}, err
	}

	in, err := resolveCreateInputs(cmd, dataDir, prev, log)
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

	if err := sshkey.Generate(datadir.SSHDir(dataDir, name), log); err != nil {
		return nil, nil, provider.Request{}, fmt.Errorf("generating SSH key: %w", err)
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

// prepareRecreate validates and builds the request for a new VM, asks for
// confirmation, and only then destroys the box's existing VM and disk.
//
// The VM used to be destroyed first, so a typo in --profile or a shell
// without TAILSCALE_AUTHKEY left the box with no VM -- and everything on its
// disk gone -- and the command failing.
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

	in, err := resolveCreateInputs(cmd, dataDir, st, log)
	if err != nil {
		return nil, provider.Request{}, err
	}

	// buildCreateRequest updates st for the new VM; logging out of the
	// tailnet needs the box as it is now.
	prevState := *st

	req, err := buildCreateRequest(cmd, p, st, dataDir, in, log)
	if err != nil {
		return nil, provider.Request{}, err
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

	leaveTailnet(cmd, p, provider.Request{Box: &prevState, Config: req.Config},
		sshkey.PrivateKeyPath(datadir.SSHDir(dataDir, st.Name)), log)

	log.Info("recreate: deleting VM", "name", st.Name)

	destroyErr := p.DestroyVM(cmd.Context(), req)

	// DestroyVM clears the identifiers of what it deleted, even on failure.
	if err := state.Save(stateFile, st, log); err != nil {
		return nil, provider.Request{}, errors.Join(destroyErr, fmt.Errorf("recreate: saving state: %w", err))
	}

	if destroyErr != nil {
		return nil, provider.Request{}, fmt.Errorf("recreate: deleting VM: %w", destroyErr)
	}

	return p, req, nil
}

// requireSameProvider rejects an explicit --provider that differs from the
// existing box's provider.
func requireSameProvider(cmd *cobra.Command, st *state.Box, hint string) error {
	if !cmd.Flags().Changed("provider") {
		return nil
	}

	want, err := getFlag(cmd, "provider")
	if err != nil {
		return err
	}

	if want != st.Provider {
		return fmt.Errorf("box %q is a %s box, not %s%s", st.Name, st.Provider, want, hint)
	}

	return nil
}

// prepareResume builds the request for starting an existing box. It needs no
// auth key, profile or cloud-init: those apply only to creating a VM, and a
// provider that finds the VM gone asks for them with ErrNeedsCreate.
func prepareResume(cmd *cobra.Command, reg *provider.Registry, st *state.Box) (provider.Provider, provider.Request, error) {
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

	p, err := reg.Get(st.Provider)
	if err != nil {
		return nil, provider.Request{}, fmt.Errorf("getting provider: %w", err)
	}

	cfg, err := p.ParseConfig(cmd.Flags())
	if err != nil {
		return nil, provider.Request{}, err
	}

	return p, provider.Request{Box: st, Config: cfg}, nil
}

// matchesCreateSetting reports whether a create-only flag asks for what the
// box was created with.
//
// Such a flag changes nothing on an existing box, and refusing it broke the
// obvious retry: re-running the same 'up --no-tailscale' after a first create
// that failed partway was refused, with a pointer to a destructive --recreate.
func matchesCreateSetting(cmd *cobra.Command, st *state.Box, flag string) (bool, error) {
	switch flag {
	case "no-tailscale":
		noTailscale, err := getBoolFlag(cmd, flag)
		if err != nil {
			return false, err
		}

		return noTailscale == (st.Network == state.NetworkPublic), nil

	case "ssh-allow-cidr":
		v, err := getFlag(cmd, flag)
		if err != nil {
			return false, err
		}

		cidr, err := provider.NormaliseCIDR(v)
		if err != nil {
			return false, err
		}

		return st.Network == state.NetworkPublic && cidr == st.SSHAllowCIDR, nil

	case "profile":
		v, err := getFlag(cmd, flag)

		return err == nil && v == st.Profile, err
	}

	return false, nil
}

// finishUp waits for SSH, records where the box was reached, refreshes the
// host alias, and prints a summary.
//
// It runs without the box lock: the wait can take minutes, and holding the
// lock blocked every other command on the box -- including 'firewall allow',
// the way in when the tailnet is the problem. The lock is taken again only to
// record the result.
func finishUp(cmd *cobra.Command, st *state.Box, dataDir, name string, log *slog.Logger) error {
	timeout, err := waitTimeout(cmd)
	if err != nil {
		return err
	}

	if timeout > 0 {
		if !st.HasHost() {
			return fmt.Errorf("box %s is up but has no reachable address: the provider reported no "+
				"public IP; re-run with --verbose, or pass --wait 0 to skip the readiness check", name)
		}

		keyPath := sshkey.PrivateKeyPath(datadir.SSHDir(dataDir, name))

		addr, err := waitForSSH(cmd.Context(), cmd.ErrOrStderr(), keyPath, st.SSHPort, timeout, log,
			func(ctx context.Context) (string, error) { return boxAddress(ctx, st, log) })
		if err != nil {
			// The recorded tailnet name is left alone. It used to be cleared
			// here -- on Ctrl-C, on a slow boot, whenever the probe failed --
			// and the box then fell back to its public IP, which its firewall
			// denies, leaving every later command unable to connect.
			return explainUnreachable(st, err)
		}

		if st.Network == state.NetworkTailscale && addr != st.TailscaleHost {
			if err := recordTailnetHost(cmd.Context(), dataDir, name, addr, log); err != nil {
				log.Warn("could not record the box's tailnet name", "error", err)
			}

			st.TailscaleHost = addr
		}
	}

	// Keep the host alias current, and make sure ~/.ssh/config includes it so
	// `ssh codebox-<name>` works without running filesync first.
	if st.HasHost() {
		if err := sshconfig.WriteBoxEntry(dataDir, name, st.Host(), st.SSHPort); err != nil {
			log.Warn("could not update SSH config entry", "error", err)
		}

		if err := sshconfig.EnsureInclude(dataDir); err != nil {
			log.Warn("could not add Include to ~/.ssh/config", "error", err)
		}
	}

	out := cmd.OutOrStdout()

	_, err = fmt.Fprintf(out, "Name:     %s\nProvider: %s\nStatus:   %s\nHost:     %s\nSSH Port: %d\n",
		st.Name, st.Provider, st.Status, dash(st.Host()), st.SSHPort)

	return err
}

// recordTailnetHost saves the address a tailnet box was reached at, under the
// box lock, onto freshly loaded state: another command may have changed the
// box while the lock was released.
func recordTailnetHost(ctx context.Context, dataDir, name, addr string, log *slog.Logger) error {
	ctx, cancel := contextWithTimeoutDetached(ctx, 30*time.Second)
	defer cancel()

	unlock, err := state.LockBoxWait(ctx, dataDir, name)
	if err != nil {
		return err
	}

	defer func() {
		if err := unlock(); err != nil {
			log.Warn("releasing box lock", "error", err)
		}
	}()

	stateFile := state.Path(datadir.BoxDir(dataDir, name))

	st, err := state.Load(stateFile)
	if err != nil {
		return err
	}

	st.TailscaleHost = addr

	return state.Save(stateFile, st, log)
}

// sshPollInterval is how often waitForSSH retries. A variable for tests.
//
//nolint:gochecknoglobals // Test seam.
var sshPollInterval = 5 * time.Second

// waitForSSH polls until an SSH connection with key auth succeeds, for up to
// timeout, and returns the address that worked.
//
// The address is looked up again on every attempt: a box that has just been
// created joins the tailnet some time into its boot, and only then can it be
// found.
func waitForSSH(
	ctx context.Context, progress io.Writer, keyPath string, port int,
	timeout time.Duration, log *slog.Logger, address func(context.Context) (string, error),
) (string, error) {
	cfg, err := sshClientConfig(keyPath)
	if err != nil {
		return "", err
	}

	deadline := time.Now().Add(timeout)

	var lastErr error

	writeProgress(progress, "Waiting for SSH to become ready...")
	defer writeProgress(progress, "\n")

	for attempt := 1; ; attempt++ {
		host, err := address(ctx)
		if err == nil {
			addr := net.JoinHostPort(host, strconv.Itoa(port))
			log.Debug("waitForSSH attempt", "attempt", attempt, "addr", addr)

			if err = probeSSH(ctx, addr, cfg); err == nil {
				writeProgress(progress, " ready")

				return host, nil
			}
		}

		lastErr = err

		if ctx.Err() != nil {
			return "", ctx.Err()
		}

		if time.Now().After(deadline) {
			return "", fmt.Errorf("SSH not ready after %s: %w", timeout, lastErr)
		}

		writeProgress(progress, ".")

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(min(sshPollInterval, time.Until(deadline)+time.Millisecond)):
		}
	}
}

// sshClientConfig returns the client configuration for codebox's own SSH
// connections to a box, authenticating with the key at keyPath.
func sshClientConfig(keyPath string) (*ssh.ClientConfig, error) {
	keyData, err := os.ReadFile(keyPath) //nolint:gosec // G304: path is built from the data dir and a validated box name.
	if err != nil {
		return nil, fmt.Errorf("reading private key: %w", err)
	}

	signer, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		return nil, fmt.Errorf("parsing private key: %w", err)
	}

	return &ssh.ClientConfig{
		User: state.DefaultUser,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		// G106: host key verification is not implemented. These connections
		// go to a VM whose host key codebox has never seen; the readiness
		// probe carries no payload, and logging out of the tailnet sends
		// nothing secret.
		//
		// The interactive paths (ssh, opencode, and the generated ssh_config)
		// are likewise unverified, which matters most on the break-glass
		// public path where the network is hostile by assumption. See the
		// Security notes in the README.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // See note above.
		Timeout:         5 * time.Second,
	}, nil
}

// ignoreErr discards an error that cannot affect the outcome, explicitly.
func ignoreErr(error) {}

// dialSSH opens an SSH client connection. Unlike ssh.Dial it honours ctx, so
// an interrupt does not wait out the dial or the handshake.
func dialSSH(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*ssh.Client, func(), error) {
	dialer := net.Dialer{Timeout: cfg.Timeout}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}

	// Closing the connection is how an interrupt aborts it; its own error is
	// irrelevant, since the caller reports ctx.Err().
	stop := context.AfterFunc(ctx, func() { ignoreErr(conn.Close()) })

	if err := conn.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		stop()

		return nil, nil, errors.Join(err, conn.Close())
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		stop()

		return nil, nil, errors.Join(err, conn.Close())
	}

	// The handshake deadline must not cut off a command that follows it.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		stop()

		return nil, nil, errors.Join(err, conn.Close())
	}

	return ssh.NewClient(c, chans, reqs), func() { stop() }, nil
}

// probeSSH completes one SSH handshake with key authentication.
func probeSSH(ctx context.Context, addr string, cfg *ssh.ClientConfig) error {
	client, stop, err := dialSSH(ctx, addr, cfg)
	if err != nil {
		return err
	}

	defer stop()

	return client.Close()
}

// resolveBootstrapCIDR determines which source range may reach a box created
// with --no-tailscale.
//
// A range chosen with --ssh-allow-cidr, now or when the box was created, is
// used as is, and reported as chosen so it is recorded; otherwise this
// machine's address is detected. Rebuilding a box's VM used to detect it
// afresh even when the box had been created for a wider range, silently
// narrowing who could reach it.
func resolveBootstrapCIDR(cmd *cobra.Command, prev *state.Box) (cidr string, chosen bool, err error) {
	explicit, err := getFlag(cmd, "ssh-allow-cidr")
	if err != nil {
		return "", false, err
	}

	if explicit != "" {
		cidr, err = provider.NormaliseCIDR(explicit)

		return cidr, err == nil, err
	}

	if prev != nil && prev.SSHAllowCIDR != "" {
		return prev.SSHAllowCIDR, true, nil
	}

	addr, err := publicip.Detect(cmd.Context(), nil)
	if err != nil {
		return "", false, fmt.Errorf("%w; pass --ssh-allow-cidr explicitly to choose which range may reach the box", err)
	}

	cidr, err = provider.NormaliseCIDR(addr.String())

	return cidr, false, err
}
