// Package state persists per-box metadata under the codebox data directory.
//
// A box's state file is the only local record of the cloud resources codebox
// created. Losing it means a running, billed VM that codebox can no longer see
// or delete, so writes are atomic and durable and concurrent access is
// serialised with an advisory lock.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/boxname"
)

// Status constants for Box.
const (
	StatusUp      = "up"
	StatusDown    = "down"
	StatusUnknown = "unknown"

	// StatusProvisioning marks a box whose cloud resources are being created.
	// It is written before the provider is called so that an interrupted or
	// failed creation still leaves a record to clean up from.
	StatusProvisioning = "provisioning"

	// StatusDeleted marks a box whose cloud resources were deleted while its
	// local state and SSH keys were kept ('rm --keep-local'). 'up' creates
	// it afresh.
	StatusDeleted = "deleted"
)

// Network modes record how a box is reached. The mode is chosen when a box is
// created and never inferred from later flags: resuming a box must not change
// how it is reached.
const (
	// NetworkTailscale boxes join the tailnet and are reached by their
	// MagicDNS name; their cloud firewall denies public SSH.
	NetworkTailscale = "tailscale"

	// NetworkPublic boxes are reached on their public IP, with the firewall
	// scoped to the addresses allowed at creation.
	NetworkPublic = "public"
)

// Well-known defaults shared across providers and CLI.
const (
	DefaultSSHPort = 2222
	DefaultUser    = "dev"
)

// SchemaVersion is the current on-disk format version.
//
// Increment this whenever the meaning of a field changes, and teach Load to
// read the previous version.
const SchemaVersion = 1

// filePerm keeps state files owner-only: ProviderData holds cloud resource
// identifiers.
const filePerm = 0o600

// ErrSchemaTooNew is returned when a state file was written by a newer codebox.
var ErrSchemaTooNew = errors.New("state file was written by a newer version of codebox")

// ErrSchemaUnsupported is returned for a state file without a schema version,
// which this version of codebox never writes.
var ErrSchemaUnsupported = errors.New("unsupported state file")

// Box represents the persisted state of a box.
//
// Field tags are explicit and must not be changed: renaming a Go field without
// its tag silently orphans the persisted value, which for ProviderData means
// losing the cloud resource IDs needed to delete a running VM.
type Box struct {
	SchemaVersion int               `json:"schema_version"`
	Name          string            `json:"name"`
	Provider      string            `json:"provider"`
	Status        string            `json:"status"`
	IP            string            `json:"ip"`
	SSHPort       int               `json:"ssh_port"`
	Image         string            `json:"image"`
	Profile       string            `json:"profile"`
	ProviderData  map[string]string `json:"provider_data"`

	// Network is how the box is reached: NetworkTailscale or NetworkPublic.
	Network string `json:"network"`

	// SSHAllowCIDR is the source range a NetworkPublic box was created to
	// admit, when one was chosen explicitly with --ssh-allow-cidr. It is
	// reused when the box's VM is rebuilt. Empty means this machine's
	// address, detected afresh each time.
	SSHAllowCIDR string `json:"ssh_allow_cidr"`

	// TailscaleHost is the box's MagicDNS name on the tailnet, as last
	// resolved. It can differ from the name the box asked for: a recreated
	// box joins as codebox-<name>-1 while its predecessor still holds the
	// name.
	TailscaleHost string `json:"tailscale_host"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Host returns the address to connect to.
//
// A tailnet box is reached only over the tailnet: by its resolved MagicDNS
// name, or the name it asked for until one has been resolved. It never falls
// back to the public IP, which its firewall denies -- that fallback made
// every command hang on a connect that could not succeed. A public box is
// reached on its IP.
func (s *Box) Host() string {
	if s.Network == NetworkTailscale {
		if s.TailscaleHost != "" {
			return s.TailscaleHost
		}

		return boxname.HostPrefix + s.Name
	}

	return s.IP
}

// PublicHost returns the box's public address, for break-glass access when
// the tailnet is unavailable.
func (s *Box) PublicHost() string {
	return s.IP
}

// HasHost reports whether the box has any reachable address.
func (s *Box) HasHost() bool {
	return s.Host() != ""
}

// EnsureProviderData initialises the ProviderData map if it is nil.
func (s *Box) EnsureProviderData() {
	if s.ProviderData == nil {
		s.ProviderData = make(map[string]string)
	}
}

// SetUp marks the box as running and records its network details.
func (s *Box) SetUp(ip string) {
	s.Status = StatusUp
	s.IP = ip

	// Preserve a non-default port that was previously discovered or imported.
	if s.SSHPort == 0 {
		s.SSHPort = DefaultSSHPort
	}

	s.UpdatedAt = time.Now()
}

// SetDown marks the box as stopped.
func (s *Box) SetDown() {
	s.Status = StatusDown
	s.UpdatedAt = time.Now()
}

// SetDeleted marks the box as having no cloud resources left.
func (s *Box) SetDeleted() {
	s.Status = StatusDeleted
	s.IP = ""
	s.UpdatedAt = time.Now()
}

// SetProvisioning marks the box as having cloud resources in flight.
func (s *Box) SetProvisioning() {
	s.Status = StatusProvisioning
	s.UpdatedAt = time.Now()
}

// Path returns the path to the state file within a box directory.
func Path(boxDir string) string {
	return filepath.Join(boxDir, "state.json")
}

// Load reads and unmarshals a state file.
func Load(stateFile string) (*Box, error) {
	data, err := os.ReadFile(stateFile) //nolint:gosec // G304: path is built from the data dir and a validated box name.
	if err != nil {
		return nil, fmt.Errorf("reading state file: %w", err)
	}

	var s Box
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("unmarshaling state: %w", err)
	}

	switch {
	case s.SchemaVersion > SchemaVersion:
		// Decoding it anyway would drop unknown fields on the next Save.
		return nil, fmt.Errorf("%w: file reports version %d, this build supports %d",
			ErrSchemaTooNew, s.SchemaVersion, SchemaVersion)

	case s.SchemaVersion < 1:
		return nil, fmt.Errorf("%w: %s has no schema_version and was not written by this version of codebox",
			ErrSchemaUnsupported, stateFile)
	}

	// State written before the network mode was recorded came from
	// pre-release builds of this version, which put a box on the tailnet
	// unless --no-tailscale was passed, so that is assumed. Whether a
	// tailnet name was recorded is no guide: those builds cleared it after a
	// failed wait for SSH, and set it when a box without Tailscale was
	// resumed. A box created with --no-tailscale by such a build needs
	// 'codebox up --recreate --no-tailscale'.
	if s.Network == "" {
		s.Network = NetworkTailscale
	}

	return &s, nil
}

// Save marshals and writes the state file atomically and durably.
func Save(stateFile string, state *Box, log *slog.Logger) error {
	state.SchemaVersion = SchemaVersion

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling state: %w", err)
	}

	log.Debug("saving state", "file", stateFile, "status", state.Status)

	if err := atomicfile.Write(stateFile, data, filePerm); err != nil {
		return fmt.Errorf("writing state file: %w", err)
	}

	return nil
}

// ListAll reads all box subdirectories of dataDir and returns their state.
//
// Entries that are not boxes are skipped silently. Directories that look like
// boxes but cannot be read are reported through log, not stderr, so the
// warning can be silenced or captured like any other diagnostic.
func ListAll(dataDir string, log *slog.Logger) ([]*Box, error) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}

		return nil, fmt.Errorf("reading data directory: %w", err)
	}

	var states []*Box

	for _, entry := range entries {
		if !entry.IsDir() || boxname.Reserved[entry.Name()] {
			continue
		}

		// Hidden directories are not boxes; this also skips the dot-prefixed
		// temporary files atomicfile creates during a write.
		if entry.Name()[0] == '.' {
			continue
		}

		stateFile := Path(filepath.Join(dataDir, entry.Name()))

		s, err := Load(stateFile)
		if err != nil {
			// A directory with no state file is not a box, so it is not
			// worth reporting; anything else indicates real corruption.
			if !errors.Is(err, fs.ErrNotExist) {
				log.Warn("skipping unreadable box directory", "name", entry.Name(), "error", err)
			}

			continue
		}

		states = append(states, s)
	}

	return states, nil
}
