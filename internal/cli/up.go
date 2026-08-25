package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/logging"
	"github.com/plombardi89/codebox/internal/profile"
	"github.com/plombardi89/codebox/internal/provider"
	azureprovider "github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

func newUpCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "up <name>",
		Short: "Create or start a codebox",
		Args:  withBoxName(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUp(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().String("provider", hetzner.Name,
		fmt.Sprintf("cloud provider to use (%s or %s)", hetzner.Name, azureprovider.Name))
	cmd.Flags().String("hetzner-server-type", "cx33", "Hetzner server type")
	cmd.Flags().String("hetzner-location", "hel1", "Hetzner datacenter location")
	cmd.Flags().String("hetzner-image", "fedora-43", "Hetzner OS image")
	cmd.Flags().String("azure-vm-size", "standard_d2ads_v6", "Azure VM size")
	cmd.Flags().String("azure-location", "canadacentral", "Azure region")
	cmd.Flags().String("azure-subscription-id", "", "Azure subscription ID (overrides AZURE_SUBSCRIPTION_ID)")
	cmd.Flags().Bool("tailscale", false, "enable TailScale setup on the VM")
	cmd.Flags().Bool("recreate", false, "delete and recreate the box with fresh cloud-init config")
	cmd.Flags().String("profile", "", "box profile name to load from ~/.codebox/profiles/<name>.yaml")

	addWaitFlag(cmd, "5m")

	return cmd
}

// buildProviderOpts generates the cloud-init user-data and collects all
// provider-specific flags into an opts map suitable for Provider.Up().
// It is used by both the new-box and resume paths so that a provider can
// recreate a deleted VM with the same configuration.
func buildProviderOpts(cmd *cobra.Command, providerName, dataDir, boxName, pubKey string, extraPackages []string, log *slog.Logger) (map[string]string, error) {
	// Build cloud-init user-data.
	ciCfg := cloudinit.Config{
		SSHPubKey:     pubKey,
		ExtraPackages: extraPackages,
		BoxName:       boxName,
	}

	tailscale, err := getBoolFlag(cmd, "tailscale")
	if err != nil {
		return nil, err
	}

	if tailscale {
		authKey := os.Getenv("TAILSCALE_AUTHKEY")
		if authKey == "" {
			return nil, fmt.Errorf("--tailscale requires TAILSCALE_AUTHKEY environment variable to be set")
		}

		ciCfg.TailScaleAuth = authKey
	}

	userData, err := cloudinit.Generate(ciCfg, log)
	if err != nil {
		return nil, fmt.Errorf("generating cloud-init: %w", err)
	}

	opts := map[string]string{"user-data": userData}

	switch providerName {
	case hetzner.Name:
		for _, kv := range []struct{ flag, key string }{
			{"hetzner-server-type", "server-type"},
			{"hetzner-location", "location"},
			{"hetzner-image", "image"},
		} {
			v, err := getFlag(cmd, kv.flag)
			if err != nil {
				return nil, err
			}

			opts[kv.key] = v
		}
	case azureprovider.Name:
		for _, kv := range []struct{ flag, key string }{
			{"azure-vm-size", "vm-size"},
			{"azure-location", "location"},
			{"azure-subscription-id", "subscription-id"},
		} {
			v, err := getFlag(cmd, kv.flag)
			if err != nil {
				return nil, err
			}

			opts[kv.key] = v
		}
		// Pass SSH private key so the Azure provider can store it in Key Vault.
		privKeyData, err := os.ReadFile(sshkey.PrivateKeyPath(datadir.SSHDir(dataDir, boxName)))
		if err != nil {
			return nil, fmt.Errorf("reading private key for Key Vault: %w", err)
		}

		opts["ssh-private-key"] = string(privKeyData)

	default:
		return nil, fmt.Errorf("unknown provider %q: valid providers are %s and %s",
			providerName, hetzner.Name, azureprovider.Name)
	}

	return opts, nil
}

// destroyExistingVM deletes only the VM (and its boot disk) for an existing
// box so that runUp can recreate it from scratch with fresh cloud-init config.
// Infrastructure (networks, keys, Key Vault, etc.) and local state are kept.
// If no state file exists, this is a no-op.
func destroyExistingVM(cmd *cobra.Command, reg *provider.Registry, stateFile string, log *slog.Logger) error {
	st, err := state.Load(stateFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // nothing to destroy
		}

		return fmt.Errorf("loading state for recreate: %w", err)
	}

	p, err := reg.Get(st.Provider)
	if err != nil {
		return fmt.Errorf("getting provider for recreate: %w", err)
	}

	// Inject Azure subscription ID override if provided.
	azSubID, err := getFlag(cmd, "azure-subscription-id")
	if err != nil {
		return err
	}

	if azSubID != "" {
		st.EnsureProviderData()
		st.ProviderData[azureprovider.KeySubscriptionID] = azSubID
	}

	log.Info("recreate: deleting VM", "name", st.Name)

	if err := p.DestroyVM(cmd.Context(), st); err != nil {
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
func loadOrInitBox(cmd *cobra.Command, stateFile, dataDir, name string, log *slog.Logger) (*state.Box, error) {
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

	log.Info("creating new box", "name", name)

	if err := datadir.EnsureBoxDir(dataDir, name); err != nil {
		return nil, fmt.Errorf("creating box directory: %w", err)
	}

	if err := sshkey.Generate(datadir.SSHDir(dataDir, name), log); err != nil {
		return nil, fmt.Errorf("generating SSH key: %w", err)
	}

	providerName, err := getFlag(cmd, "provider")
	if err != nil {
		return nil, err
	}

	log.Debug("provider selected", "provider", providerName)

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
	unlock, err := state.LockBox(boxDir)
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

	st, err := loadOrInitBox(cmd, stateFile, dataDir, name, log)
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
	upOpts, err := buildProviderOpts(cmd, st.Provider, dataDir, name, pubKey, extraPackages, log)
	if err != nil {
		return err
	}

	log.Debug("provider opts", "opts", logging.RedactMap(upOpts))

	// Record the intent to create cloud resources *before* calling the
	// provider. If Up fails partway, or the process is interrupted, the state
	// file still names the box and its provider so the resources can be found
	// and deleted. Previously state was written only after a successful Up,
	// so an interruption left a running, billed VM with no local record.
	st.SetProvisioning()

	if err := state.Save(stateFile, st, log); err != nil {
		return fmt.Errorf("recording provisioning state: %w", err)
	}

	log.Info("calling provider.Up", "provider", st.Provider, "name", name)

	st, err = p.Up(cmd.Context(), st, pubKey, upOpts)
	if err != nil {
		return fmt.Errorf("bringing up box: %w", err)
	}

	if err := state.Save(stateFile, st, log); err != nil {
		return fmt.Errorf("saving state: %w", err)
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
		if st.IP == "" {
			return fmt.Errorf("box %s is up but the provider reported no IP address; "+
				"re-run with --verbose, or pass --wait 0 to skip the readiness check", name)
		}

		keyPath := sshkey.PrivateKeyPath(datadir.SSHDir(dataDir, name))
		if err := waitForSSH(cmd.Context(), keyPath, st.IP, st.SSHPort, timeout, log); err != nil {
			return err
		}
	}

	// Keep the host alias current, and make sure ~/.ssh/config includes it so
	// `ssh codebox-<name>` works without running filesync first.
	if st.IP != "" {
		if err := sshconfig.WriteBoxEntry(dataDir, name, st.IP, st.SSHPort); err != nil {
			log.Warn("could not update SSH config entry", "error", err)
		}

		if err := sshconfig.EnsureInclude(dataDir); err != nil {
			log.Warn("could not add Include to ~/.ssh/config", "error", err)
		}
	}

	out := cmd.OutOrStdout()

	_, err = fmt.Fprintf(out, "Name:     %s\nProvider: %s\nStatus:   %s\nIP:       %s\nSSH Port: %d\n",
		st.Name, st.Provider, st.Status, st.IP, st.SSHPort)

	return err
}

// waitForSSH polls the VM until an SSH connection with key auth succeeds.
// It retries for up to timeout, using a 5-second poll interval.
func waitForSSH(ctx context.Context, keyPath, ip string, port int, timeout time.Duration, log *slog.Logger) error {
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
		// G106: this probe runs against a VM whose host key is not yet known.
		// Replaced by trust-on-first-use host key pinning in the Tailscale work;
		// until then the probe only reports reachability and carries no payload.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // See note above.
		Timeout:         5 * time.Second,
	}

	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))

	const pollInterval = 5 * time.Second

	deadline := time.Now().Add(timeout)
	attempt := 0

	fmt.Printf("Waiting for SSH to become ready...")

	for {
		if time.Now().After(deadline) {
			fmt.Println()
			return fmt.Errorf("SSH not ready after %s", timeout)
		}

		if ctx.Err() != nil {
			fmt.Println()
			return ctx.Err()
		}

		attempt++
		log.Debug("waitForSSH attempt", "attempt", attempt, "addr", addr)

		conn, err := ssh.Dial("tcp", addr, cfg)
		if err == nil {
			if closeErr := conn.Close(); closeErr != nil {
				log.Debug("closing SSH probe connection", "error", closeErr)
			}

			fmt.Println(" ready")

			return nil
		}

		fmt.Print(".")
		time.Sleep(pollInterval)
	}
}
