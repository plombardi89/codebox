// Package state persists per-box metadata under the codebox data directory.
//
// A box's state file is the only local record of the cloud resources codebox
// created. Losing it means a running, billed VM that codebox can no longer see
// or delete, so writes are atomic and durable and concurrent access is
// serialized with an advisory lock.
package state

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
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

	// TailscaleSSHPort is the port Tailscale SSH answers on, on a box's
	// tailnet address.
	TailscaleSSHPort = 22
)

// SchemaVersion is the current on-disk format version.
//
// Increment this whenever the meaning of a field changes, and teach Load to
// read the previous version.
//
// Version 2 came with cloud boxes reached with Tailscale SSH, on port 22
// with no key, as tailscale_ssh records: a codebox that predates it would
// take such a box for one reached with its key, and fail to reach it, rather
// than refuse it as written by a newer codebox.
//
// Version 3 came with state shared between machines (see statesync): a
// codebox that predates it neither brings a box's state up to date before
// acting on it, nor sends what it changed, and would act on a box another
// machine has changed since -- creating a second VM for it, say -- rather
// than refuse it as written by a newer codebox.
//
// Versions 1 and 2 mean the same, and are read unchanged; Save writes them
// as version 3.
const SchemaVersion = 3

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

	// VMID identifies the box's VM, as its provider does: it is the same for
	// as long as the VM exists, and a VM rebuilt with the same settings gets
	// a new one. Providers record it whenever they find the VM, and clear it
	// when they delete it. Empty means no VM is known.
	VMID string `json:"vm_id"`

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

	// TailscaleSSH is set for a tailnet box reached with Tailscale SSH, on
	// TailscaleSSHPort, which logs the connecting tailnet machine in with no
	// key, rather than with the box's key, on sshd. It is chosen with the
	// box's VM, by its provider.
	TailscaleSSH bool `json:"tailscale_ssh"`

	// TTLGrants are the public SSH allowances that 'firewall allow --ttl'
	// commands are holding open, to revoke when their time is up.
	TTLGrants []TTLGrant `json:"ttl_grants"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TTLGrant records a public SSH allowance that a 'firewall allow --ttl'
// command holds open, and will revoke when its time is up.
//
// The command revokes the allowance only while its record is here. A command
// that takes the range over -- 'firewall revoke', a permanent 'firewall
// allow', a rebuilt VM whose firewall starts afresh -- removes the record, and
// the timer then leaves the range alone, even if it has been granted again.
type TTLGrant struct {
	// ID identifies the grant, and so the command holding it.
	ID string `json:"id"`

	// CIDR is the range allowed, in normalized form.
	CIDR string `json:"cidr"`

	// Expires is when the holding command is due to revoke it. A record
	// past its expiry belongs to a command that stopped without revoking.
	Expires time.Time `json:"expires"`
}

// AddTTLGrant records a grant of cidr until expires, and returns its ID.
func (s *Box) AddTTLGrant(cidr string, expires time.Time) string {
	id := rand.Text()

	s.TTLGrants = append(s.TTLGrants, TTLGrant{ID: id, CIDR: cidr, Expires: expires})

	return id
}

// HasTTLGrant reports whether the grant with the given ID is still recorded.
func (s *Box) HasTTLGrant(id string) bool {
	return slices.ContainsFunc(s.TTLGrants, func(g TTLGrant) bool { return g.ID == id })
}

// RemoveTTLGrant removes the record of the grant with the given ID.
func (s *Box) RemoveTTLGrant(id string) {
	s.TTLGrants = slices.DeleteFunc(s.TTLGrants, func(g TTLGrant) bool { return g.ID == id })
}

// RemoveTTLGrantsFor removes the records of every grant of cidr, and returns
// them.
func (s *Box) RemoveTTLGrantsFor(cidr string) []TTLGrant {
	var removed []TTLGrant

	s.TTLGrants = slices.DeleteFunc(s.TTLGrants, func(g TTLGrant) bool {
		if g.CIDR == cidr {
			removed = append(removed, g)

			return true
		}

		return false
	})

	return removed
}

// TTLGrantFor returns the recorded grant of cidr that runs longest.
func (s *Box) TTLGrantFor(cidr string) (TTLGrant, bool) {
	var (
		found TTLGrant
		ok    bool
	)

	for _, g := range s.TTLGrants {
		if g.CIDR == cidr && (!ok || g.Expires.After(found.Expires)) {
			found, ok = g, true
		}
	}

	return found, ok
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

// EnsureProviderData initializes the ProviderData map if it is nil.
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

// SetDeleted marks the box as having no cloud resources left, and so no
// firewall for a --ttl grant to be open on.
func (s *Box) SetDeleted() {
	s.Status = StatusDeleted
	s.IP = ""
	s.TTLGrants = nil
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

	// Pre-release builds did not record the mode and put boxes on the
	// tailnet by default; a recorded tailnet name is no guide either way.
	if s.Network == "" {
		s.Network = NetworkTailscale
	}

	return &s, nil
}

// ErrNameMismatch is returned for a state file that does not name the box
// directory it is in.
var ErrNameMismatch = errors.New("the state file names a different box")

// LoadBox reads the state of the box called name in dataDir.
//
// The state must name, validly, the directory it is in. Paths to a box's keys
// and state are built from the name its state records, so a state file
// copied into another box's directory, or edited by hand, would otherwise
// have commands on one box read and write another's.
func LoadBox(dataDir, name string) (*Box, error) {
	stateFile := Path(filepath.Join(dataDir, name))

	s, err := Load(stateFile)
	if err != nil {
		return nil, err
	}

	if s.Name != name {
		return nil, fmt.Errorf("%w: %s records the name %q; it may have been copied from another box",
			ErrNameMismatch, stateFile, s.Name)
	}

	if err := boxname.Validate(s.Name); err != nil {
		return nil, fmt.Errorf("%s: %w", stateFile, err)
	}

	return s, nil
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

		s, err := LoadBox(dataDir, entry.Name())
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
