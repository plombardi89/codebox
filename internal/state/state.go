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
)

// Well-known defaults shared across providers and CLI.
const (
	DefaultSSHPort = 2222
	DefaultUser    = "dev"
)

// SchemaVersion is the current on-disk format version.
//
// Version 0 denotes files written before versioning existed; they are upgraded
// in place on load. Increment this whenever the meaning of a field changes and
// add the corresponding step to migrate.
const SchemaVersion = 1

// filePerm keeps state files owner-only: ProviderData holds cloud resource
// identifiers.
const filePerm = 0o600

// ErrSchemaTooNew is returned when a state file was written by a newer codebox.
var ErrSchemaTooNew = errors.New("state file was written by a newer version of codebox")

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

	// TailscaleHost is the box's MagicDNS name, set when it was provisioned
	// with Tailscale. It is preferred over IP for every connection.
	TailscaleHost string `json:"tailscale_host"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Host returns the address to connect to.
//
// The tailnet name is preferred: it is stable across stop/start cycles, works
// while the cloud firewall denies public inbound SSH, and does not depend on
// the box having a public address at all. The public IP is a fallback for
// boxes created without Tailscale.
func (s *Box) Host() string {
	if s.TailscaleHost != "" {
		return s.TailscaleHost
	}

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

// SetProvisioning marks the box as having cloud resources in flight.
func (s *Box) SetProvisioning() {
	s.Status = StatusProvisioning
	s.UpdatedAt = time.Now()
}

// Path returns the path to the state file within a box directory.
func Path(boxDir string) string {
	return filepath.Join(boxDir, "state.json")
}

// boxV0 mirrors the on-disk layout used before schema versioning existed.
//
// That format had no struct tags, so its JSON keys are the Go field names
// ("ProviderData", "SSHPort", "CreatedAt"). Those do not bind to the current
// snake_case tags: encoding/json accepts a case-insensitive match but not one
// across a separator, so "ProviderData" and "provider_data" are unrelated keys.
// Decoding a v0 file through the current struct therefore silently yields an
// empty ProviderData, discarding the cloud resource identifiers that are the
// only way to find and delete a running VM.
type boxV0 struct {
	Name         string
	Provider     string
	Status       string
	IP           string
	SSHPort      int
	Image        string
	Profile      string
	ProviderData map[string]string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// toBox converts a v0 record to the current representation.
func (v boxV0) toBox() *Box {
	b := &Box{
		SchemaVersion: SchemaVersion,
		Name:          v.Name,
		Provider:      v.Provider,
		Status:        v.Status,
		IP:            v.IP,
		SSHPort:       v.SSHPort,
		Image:         v.Image,
		Profile:       v.Profile,
		ProviderData:  v.ProviderData,
		CreatedAt:     v.CreatedAt,
		UpdatedAt:     v.UpdatedAt,
	}

	// v0 predates Tailscale support, so such boxes are reached by IP.
	if b.SSHPort == 0 {
		b.SSHPort = DefaultSSHPort
	}

	if b.Status == "" {
		b.Status = StatusUnknown
	}

	return b
}

// Load reads and unmarshals a state file, migrating older schema versions.
func Load(stateFile string) (*Box, error) {
	data, err := os.ReadFile(stateFile) //nolint:gosec // G304: path is built from the data dir and a validated box name.
	if err != nil {
		return nil, fmt.Errorf("reading state file: %w", err)
	}

	// Read the version first: the field layout to decode into depends on it.
	var probe struct {
		SchemaVersion int `json:"schema_version"`
	}

	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("unmarshaling state: %w", err)
	}

	switch {
	case probe.SchemaVersion > SchemaVersion:
		return nil, fmt.Errorf("%w: file reports version %d, this build supports %d",
			ErrSchemaTooNew, probe.SchemaVersion, SchemaVersion)

	case probe.SchemaVersion == 0:
		// No version field: a pre-versioning file.
		var v0 boxV0
		if err := json.Unmarshal(data, &v0); err != nil {
			return nil, fmt.Errorf("unmarshaling v0 state: %w", err)
		}

		return v0.toBox(), nil
	}

	var s Box
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("unmarshaling state: %w", err)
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
