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
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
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

// Load reads and unmarshals a state file, migrating older schema versions.
func Load(stateFile string) (*Box, error) {
	data, err := os.ReadFile(stateFile) //nolint:gosec // G304: path is built from the data dir and a validated box name.
	if err != nil {
		return nil, fmt.Errorf("reading state file: %w", err)
	}

	var s Box
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("unmarshaling state: %w", err)
	}

	if err := migrate(&s); err != nil {
		return nil, err
	}

	return &s, nil
}

// migrate upgrades a loaded box to the current schema version in place.
func migrate(s *Box) error {
	if s.SchemaVersion > SchemaVersion {
		return fmt.Errorf("%w: file reports version %d, this build supports %d",
			ErrSchemaTooNew, s.SchemaVersion, SchemaVersion)
	}

	if s.SchemaVersion == SchemaVersion {
		return nil
	}

	// v0 -> v1: files predating versioning used Go field names as JSON keys
	// (Name, ProviderData, ...) rather than snake_case tags. Those keys no
	// longer bind, so a v0 file loads with zero values and is repaired here
	// from whatever did survive.
	if s.SchemaVersion == 0 {
		if s.SSHPort == 0 {
			s.SSHPort = DefaultSSHPort
		}

		if s.Status == "" {
			s.Status = StatusUnknown
		}
	}

	s.SchemaVersion = SchemaVersion

	return nil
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

// nonBoxDirs are entries in the data directory that are not boxes and must be
// skipped when enumerating.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const maps.
var nonBoxDirs = map[string]bool{
	// profile.Dir() stores box profiles here.
	"profiles": true,
	"ssh":      true,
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
		if !entry.IsDir() || nonBoxDirs[entry.Name()] {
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
