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
		Use:               "up <name>",
		Short:             "Create or start a codebox",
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
	cmd.Flags().Bool("recreate", false, "delete and recreate the box with fresh cloud-init config")
	cmd.Flags().String("profile", "", "box profile name to load from ~/.codebox/profiles/<name>.yaml")

	if err := cmd.RegisterFlagCompletionFunc("provider", completeProviderNames(reg)); err != nil {
		panic(err) // Only fails if the flag is undefined, which is a programming error.
	}

	// Each provider contributes its own namespaced flags, so adding a
	// provider requires no changes here.
	registerProviderFlags(cmd, reg)

	addWaitFlag(cmd, "5m")

	return cmd
}

// buildRequest assembles the provider request for a box: the rendered
// cloud-init document, the provider's own typed configuration, and the key
// material it needs.
//
// It replaces a stringly-typed option map whose keys were duplicated as
// literals across the CLI and both providers, and whose secrets were plain
// strings that a single log call could expose.
func buildRequest(
	cmd *cobra.Command,
	p provider.Provider,
	st *state.Box,
	dataDir, boxName, pubKey string,
	extraPackages []string,
	log *slog.Logger,
) (provider.Request, error) {
	ciCfg := cloudinit.Config{
		SSHPubKey:     pubKey,
		ExtraPackages: extraPackages,
		BoxName:       boxName,
	}

	noTailscale, err := getBoolFlag(cmd, "no-tailscale")
	if err != nil {
		return provider.Request{}, err
	}

	var allowedSSH []string

	if noTailscale {
		// Without a tailnet the box is only reachable over its public
		// address, so the firewall is scoped to a single source rather than
		// left open.
		cidr, err := resolveBootstrapCIDR(cmd)
		if err != nil {
			return provider.Request{}, err
		}

		allowedSSH = []string{cidr}
		st.Network = state.NetworkPublic

		log.Warn("provisioning without Tailscale; SSH will be reachable from the public internet",
			"allowed_from", cidr)
	} else {
		authKey := os.Getenv("TAILSCALE_AUTHKEY")
		if authKey == "" {
			return provider.Request{}, errors.New(
				"TAILSCALE_AUTHKEY is not set. Codeboxes join a tailnet so their SSH port " +
					"never has to be exposed to the internet: set TAILSCALE_AUTHKEY to an " +
					"ephemeral, pre-authorized key, or pass --no-tailscale to provision a box " +
					"reachable over its public address instead",
			)
		}

		ciCfg.TailScaleAuth = authKey
		st.Network = state.NetworkTailscale
		st.TailscaleHost = cloudinit.TailscaleHostname(boxName)
	}

	userData, err := cloudinit.Generate(ciCfg, log)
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
		AllowedSSHCIDRs: allowedSSH,
	}

	// Only read the private key for providers that escrow it.
	if e, ok := p.(provider.KeyEscrower); ok && e.EscrowsPrivateKey() {
		privKeyData, err := os.ReadFile(sshkey.PrivateKeyPath(datadir.SSHDir(dataDir, boxName)))
		if err != nil {
			return provider.Request{}, fmt.Errorf("reading private key for escrow: %w", err)
		}

		req.SSHPrivateKey = provider.NewSecret(string(privKeyData))
	}

	return req, nil
}

// destroyExistingVM deletes only the VM (and its boot disk) for an existing
// box so that runUp can recreate it from scratch with fresh cloud-init config.
// Infrastructure (networks, keys, Key Vault, etc.) and local state are kept.
// If no state file exists, this is a no-op.
func destroyExistingVM(cmd *cobra.Command, reg *provider.Registry, stateFile string, log *slog.Logger) error {
	st, err := state.Load(stateFile)
	if err != nil {
		// os.IsNotExist does not unwrap fmt.Errorf, so this was always false
		// and --recreate on a box with no local state failed instead of being
		// the documented no-op.
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}

		return fmt.Errorf("loading state for recreate: %w", err)
	}

	p, err := reg.Get(st.Provider)
	if err != nil {
		return fmt.Errorf("getting provider for recreate: %w", err)
	}

	// Provider settings now travel in the typed config rather than being
	// smuggled through the box's ProviderData map.
	cfg, err := p.ParseConfig(cmd.Flags())
	if err != nil {
		return err
	}

	log.Info("recreate: deleting VM", "name", st.Name)

	if err := p.DestroyVM(cmd.Context(), provider.Request{Box: st, Config: cfg}); err != nil {
		return fmt.Errorf("recreate: deleting VM: %w", err)
	}

	// Save updated state (provider may have cleared VM-specific keys).
	if err := state.Save(stateFile, st, log); err != nil {
		return fmt.Errorf("recreate: saving state: %w", err)
	}

	return nil
}

// resolveProfile determines which profile applies and returns its packages.
//
// An explicit --profile takes precedence over the profile persisted in state.
// The resolved name is written back to st so that a later `up` reuses it;
// previously only the new-box path did this, so `--recreate --profile X`
// applied X's packages but silently reverted to the old profile next time.
func resolveProfile(cmd *cobra.Command, st *state.Box, dataDir string, log *slog.Logger) ([]string, error) {
	profileName, err := getFlag(cmd, "profile")
	if err != nil {
		return nil, err
	}

	if profileName == "" {
		profileName = st.Profile
	}

	if profileName == "" {
		return nil, nil
	}

	prof, err := profile.Load(dataDir, profileName)
	if err != nil {
		return nil, fmt.Errorf("loading profile: %w", err)
	}

	st.Profile = profileName

	log.Info("using box profile", "profile", profileName, "packages", prof.Packages)

	return prof.Packages, nil
}

// loadOrInitBox returns the existing state for a box, or initialises state for
// a new one, ensuring its directory and SSH key pair exist either way.
func loadOrInitBox(cmd *cobra.Command, reg *provider.Registry, stateFile, dataDir, name string, log *slog.Logger) (*state.Box, error) {
	_, statErr := os.Stat(stateFile)

	switch {
	case statErr == nil:
		log.Info("loading existing box state", "name", name)

		st, err := state.Load(stateFile)
		if err != nil {
			return nil, fmt.Errorf("loading state: %w", err)
		}

		log.Debug("provider from state", "provider", st.Provider)

		return st, nil

	case !errors.Is(statErr, fs.ErrNotExist):
		// A permissions or I/O error must not be mistaken for "no such box":
		// treating it as a new box would create a second, orphaned VM.
		return nil, fmt.Errorf("checking for existing box state: %w", statErr)
	}

	providerName, err := getFlag(cmd, "provider")
	if err != nil {
		return nil, err
	}

	// Validate the provider before creating anything on disk, so an invalid
	// --provider does not leave a half-built box directory and SSH key pair
	// behind for a box that was never created.
	if _, err := reg.Get(providerName); err != nil {
		return nil, err
	}

	log.Debug("provider selected", "provider", providerName)
	log.Info("creating new box", "name", name)

	if err := datadir.EnsureBoxDir(dataDir, name); err != nil {
		return nil, fmt.Errorf("creating box directory: %w", err)
	}

	if err := sshkey.Generate(datadir.SSHDir(dataDir, name), log); err != nil {
		return nil, fmt.Errorf("generating SSH key: %w", err)
	}

	now := time.Now()

	return &state.Box{
		Name:      name,
		Provider:  providerName,
		Status:    state.StatusUnknown,
		SSHPort:   state.DefaultSSHPort,
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

func runUp(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	name := args[0]
	boxDir := datadir.BoxDir(dataDir, name)
	stateFile := state.Path(boxDir)

	// Serialise concurrent codebox operations on this box. Without the lock
	// two `up` runs both observe "no state", both create a VM, and the second
	// Save overwrites the first box's resource IDs, orphaning a billed
	// instance that codebox can no longer see or delete.
	unlock, err := state.LockBox(dataDir, name)
	if err != nil {
		return err
	}

	defer func() {
		if err := unlock(); err != nil {
			log.Warn("releasing box lock", "error", err)
		}
	}()

	// --recreate: tear down the existing VM so a fresh one is created below.
	recreate, err := getBoolFlag(cmd, "recreate")
	if err != nil {
		return err
	}

	if recreate {
		if err := destroyExistingVM(cmd, reg, stateFile, log); err != nil {
			return err
		}
	}

	st, err := loadOrInitBox(cmd, reg, stateFile, dataDir, name, log)
	if err != nil {
		return err
	}

	p, err := reg.Get(st.Provider)
	if err != nil {
		return fmt.Errorf("getting provider: %w", err)
	}

	pubKey, err := sshkey.ReadPublicKey(datadir.SSHDir(dataDir, name))
	if err != nil {
		return fmt.Errorf("reading public key: %w", err)
	}

	extraPackages, err := resolveProfile(cmd, st, dataDir, log)
	if err != nil {
		return err
	}

	// Build full opts so the provider can also recreate a deleted VM. For an
	// ordinary resume the extra fields are ignored.
	req, err := buildRequest(cmd, p, st, dataDir, name, pubKey, extraPackages, log)
	if err != nil {
		return err
	}

	// Record the intent to create cloud resources *before* calling the
	// provider, so a box that fails partway is still named in local state.
	st.SetProvisioning()

	if err := state.Save(stateFile, st, log); err != nil {
		return fmt.Errorf("recording provisioning state: %w", err)
	}

	// The provider records each resource identifier into req.Box as soon as
	// that resource exists, so persist on every exit path -- including a
	// mid-creation failure or a cancelled context. Without this, an interrupt
	// between creating the server and returning leaves a running, billed VM
	// with no local record of it.
	//
	// Registered after the unlock defer so that, running last-in-first-out,
	// the save completes while the box lock is still held.
	defer func() {
		if err := state.Save(stateFile, req.Box, log); err != nil {
			log.Error("could not persist box state; cloud resources may be unrecorded",
				"name", name, "error", err)
		}
	}()

	log.Info("calling provider.Up", "provider", st.Provider, "name", name)

	if err := p.Up(cmd.Context(), req); err != nil {
		return fmt.Errorf("bringing up box: %w", err)
	}

	return finishUp(cmd, st, dataDir, name, log)
}

// finishUp waits for SSH, refreshes the host alias, and prints a summary.
func finishUp(cmd *cobra.Command, st *state.Box, dataDir, name string, log *slog.Logger) error {
	timeout, err := waitTimeout(cmd)
	if err != nil {
		return err
	}

	if timeout > 0 {
		if !st.HasHost() {
			return fmt.Errorf("box %s is up but has no reachable address: the provider reported no "+
				"public IP and the box is not on a tailnet; re-run with --verbose, "+
				"or pass --wait 0 to skip the readiness check", name)
		}

		keyPath := sshkey.PrivateKeyPath(datadir.SSHDir(dataDir, name))
		if err := waitForSSH(cmd.Context(), cmd.ErrOrStderr(), keyPath, st.Host(), st.SSHPort, timeout, log); err != nil {
			// TailscaleHost is recorded optimistically, before the box has had
			// a chance to join the tailnet. If it never did, keeping the name
			// would make Host() prefer an address that never resolves, with no
			// fallback, for the life of the box.
			if st.TailscaleHost != "" {
				log.Warn("box did not become reachable over the tailnet; "+
					"falling back to its public address",
					"name", name, "tailscale_host", st.TailscaleHost)

				st.TailscaleHost = ""
			}

			return err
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

// waitForSSH polls the VM until an SSH connection with key auth succeeds.
// It retries for up to timeout, using a 5-second poll interval.
func waitForSSH(
	ctx context.Context, progress io.Writer, keyPath, host string, port int,
	timeout time.Duration, log *slog.Logger,
) error {
	keyData, err := os.ReadFile(keyPath) //nolint:gosec // G304: path is built from the data dir and a validated box name.
	if err != nil {
		return fmt.Errorf("reading private key: %w", err)
	}

	signer, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		return fmt.Errorf("parsing private key: %w", err)
	}

	cfg := &ssh.ClientConfig{
		User: state.DefaultUser,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		// G106: host key verification is not implemented. This probe runs
		// against a VM whose host key codebox has never seen, and it carries
		// no payload -- it only reports reachability.
		//
		// The interactive paths (ssh, opencode, and the generated ssh_config)
		// are likewise unverified, which matters most on the break-glass
		// public path where the network is hostile by assumption. Tracked for
		// trust-on-first-use pinning; see the Security notes in the README.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // See note above.
		Timeout:         5 * time.Second,
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	const pollInterval = 5 * time.Second

	deadline := time.Now().Add(timeout)
	attempt := 0

	writeProgress(progress, "Waiting for SSH to become ready...")

	for {
		if time.Now().After(deadline) {
			writeProgress(progress, "\n")
			return fmt.Errorf("SSH not ready after %s", timeout)
		}

		if ctx.Err() != nil {
			writeProgress(progress, "\n")
			return ctx.Err()
		}

		attempt++
		log.Debug("waitForSSH attempt", "attempt", attempt, "addr", addr)

		conn, err := ssh.Dial("tcp", addr, cfg)
		if err == nil {
			if closeErr := conn.Close(); closeErr != nil {
				log.Debug("closing SSH probe connection", "error", closeErr)
			}

			writeProgress(progress, " ready"+"\n")

			return nil
		}

		writeProgress(progress, ".")
		time.Sleep(pollInterval)
	}
}

// resolveBootstrapCIDR determines which source range may reach a box created
// with --no-tailscale.
func resolveBootstrapCIDR(cmd *cobra.Command) (string, error) {
	explicit, err := getFlag(cmd, "ssh-allow-cidr")
	if err != nil {
		return "", err
	}

	if explicit != "" {
		return provider.NormaliseCIDR(explicit)
	}

	addr, err := publicip.Detect(cmd.Context(), nil)
	if err != nil {
		return "", fmt.Errorf("%w; pass --ssh-allow-cidr explicitly to choose which range may reach the box", err)
	}

	return provider.NormaliseCIDR(addr.String())
}
