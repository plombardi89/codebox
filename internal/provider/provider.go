// Package provider defines the contract cloud backends implement to manage
// codebox VM lifecycles, and a registry for looking them up by name.
package provider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/state"
)

// ErrUnknownProvider is returned by Registry.Get for an unregistered name.
// It is a sentinel so callers can distinguish it with errors.Is.
var ErrUnknownProvider = errors.New("unknown provider")

// ErrNeedsCreate is returned by Provider.Up when it finds no VM to resume and
// the request carries no cloud-init document to create one with.
//
// Resuming a box needs neither a Tailscale auth key nor a profile, so the
// caller does not prepare them -- until the provider reports that the VM is
// gone, at which point the caller builds a full create request and calls Up
// again.
var ErrNeedsCreate = errors.New("the box has no VM to resume and must be created")

// Secret wraps a credential so it cannot be logged by accident.
//
// The previous option map was a plain map[string]string holding the SSH
// private key and the cloud-init document, and a single log call printed all
// of it. Secret implements fmt.Formatter, fmt.Stringer and slog.LogValuer so
// that even a direct interpolation renders as a placeholder, whatever the
// verb; the value is only reachable through Reveal, which reads as deliberate
// at the call site.
type Secret struct {
	value string
}

// NewSecret wraps a sensitive string.
func NewSecret(v string) Secret {
	return Secret{value: v}
}

// Reveal returns the underlying value. Call this only where the secret is
// actually needed, such as an outbound API request.
func (s Secret) Reveal() string {
	return s.value
}

// IsZero reports whether no secret was set.
func (s Secret) IsZero() bool {
	return s.value == ""
}

// String implements fmt.Stringer, so %v and %s render a placeholder.
func (s Secret) String() string {
	if s.value == "" {
		return ""
	}

	return "[REDACTED]"
}

// Format implements fmt.Formatter. Without it, %#v prints the struct's
// fields, and verbs a string does not accept, such as %d, print the value
// inside the error text.
func (s Secret) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, s.String()) //nolint:errcheck // fmt.State writes to a buffer and cannot fail.
}

// LogValue implements slog.LogValuer, so structured logging redacts too.
func (s Secret) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// Config is a provider-specific configuration value. It is produced by a
// provider's ParseConfig and passed back to that same provider's methods,
// which type-assert it to their own concrete type.
//
// Keeping it opaque is what lets a new provider be added without the CLI
// knowing anything about its settings.
type Config any

// Request carries everything a provider needs to act on a box.
type Request struct {
	// Box is the box being operated on.
	//
	// Providers mutate it in place to record resource identifiers and status,
	// and record each identifier as soon as the resource exists. That is the
	// caller's only handle on what was created, so it stays meaningful even
	// when a method returns an error partway through: the caller persists it
	// on every path, including cancellation.
	Box *state.Box

	// Config is the provider's own parsed configuration.
	Config Config

	// SSHPublicKey is installed into the VM's authorized_keys.
	SSHPublicKey string

	// SSHPrivateKey is supplied only by providers that escrow it, such as
	// Azure storing it in Key Vault for cross-machine discovery.
	SSHPrivateKey Secret

	// UserData is the rendered cloud-init document. It embeds bootstrap
	// credentials, so it is treated as a secret.
	//
	// It is empty when resuming an existing box. A provider that then finds
	// it must create a VM returns ErrNeedsCreate instead.
	UserData Secret

	// AllowedSSHCIDRs lists the source ranges permitted to reach the box's
	// SSH port from the public internet.
	//
	// Empty means deny all, which is the default: boxes are reached over
	// Tailscale, and public access is a deliberate break-glass action.
	AllowedSSHCIDRs []string
}

// Provider manages the lifecycle of a box on one cloud backend.
type Provider interface {
	// Name returns the identifier this provider is registered under.
	Name() string

	// RegisterFlags adds the provider's command-line flags. Implementations
	// must namespace flags with their own name, e.g. --azure-vm-size, so
	// that every provider's flags can coexist on one command.
	RegisterFlags(fs *pflag.FlagSet)

	// ParseConfig reads this provider's flags into a typed configuration.
	ParseConfig(fs *pflag.FlagSet) (Config, error)

	// Up creates the box if it does not exist, or starts it if it does. It
	// returns ErrNeedsCreate if a VM must be created but req.UserData is
	// empty.
	Up(ctx context.Context, req Request) error

	// Down stops the box, leaving its resources in place.
	Down(ctx context.Context, req Request) error

	// Delete removes all remote resources belonging to the box.
	Delete(ctx context.Context, req Request) error

	// DestroyVM deletes only the VM and its boot disk, leaving networks,
	// keys and other infrastructure intact so a later Up can recreate the
	// VM with fresh cloud-init configuration.
	DestroyVM(ctx context.Context, req Request) error

	// Status refreshes the box's status and network details from the cloud.
	Status(ctx context.Context, req Request) error
}

// Discoverer is implemented by providers that can enumerate a user's existing
// boxes from the cloud, so they can be adopted on a new machine.
//
// It is optional: Hetzner has no equivalent of the Azure resource-group tags
// and Key Vault escrow this relies on.
type Discoverer interface {
	// Discover returns the boxes belonging to the caller.
	//
	// It writes nothing locally. Deciding whether a box may be adopted --
	// and above all never replacing an existing local SSH key -- is the
	// caller's job, and must happen before anything touches the disk.
	//
	// A failure affecting only some boxes is returned alongside the boxes
	// that were found, joined with errors.Join, one error per box.
	Discover(ctx context.Context, cfg Config) ([]DiscoveredBox, error)
}

// DiscoveredBox is a box found by a Discoverer.
type DiscoveredBox struct {
	// Box is the reconstructed local state.
	Box *state.Box

	// PrivateKey is the box's SSH private key in OpenSSH PEM form.
	PrivateKey Secret
}

// KeyEscrower is implemented by providers that store a box's SSH private key
// in a managed secret store, so the box can be adopted from another machine.
//
// This is deliberately separate from Discoverer. The two happen to coincide in
// Azure today, but "can enumerate a user's boxes" and "wants the private key"
// are different capabilities, and using one as a proxy for the other would
// silently do the wrong thing for a provider that supports only one of them.
type KeyEscrower interface {
	// EscrowsPrivateKey reports whether Request.SSHPrivateKey must be
	// populated for this provider.
	EscrowsPrivateKey() bool
}

// Registry holds named Provider implementations and allows lookup by name.
//
// A Registry is built once during start-up and is read-only thereafter; it is
// not safe for concurrent registration.
type Registry struct {
	providers map[string]Provider
}

// NewRegistry creates an empty provider registry.
func NewRegistry() *Registry {
	return &Registry{providers: make(map[string]Provider)}
}

// Register adds a provider, returning an error if the name is already taken.
// A silent overwrite would make a duplicate registration impossible to notice.
func (r *Registry) Register(p Provider) error {
	name := p.Name()

	if name == "" {
		return errors.New("provider name must not be empty")
	}

	if _, exists := r.providers[name]; exists {
		return fmt.Errorf("provider %q is already registered", name)
	}

	r.providers[name] = p

	return nil
}

// MustRegister is Register for start-up wiring, where a duplicate name is a
// programming error.
func (r *Registry) MustRegister(p Provider) {
	if err := r.Register(p); err != nil {
		panic(err)
	}
}

// Get returns a registered provider by name.
func (r *Registry) Get(name string) (Provider, error) {
	p, ok := r.providers[name]
	if !ok {
		return nil, fmt.Errorf("%w %q: valid providers are %v", ErrUnknownProvider, name, r.Names())
	}

	return p, nil
}

// Names returns the registered provider names in sorted order, so help text
// and error messages can enumerate the valid values.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.providers))
	for name := range r.providers {
		names = append(names, name)
	}

	sort.Strings(names)

	return names
}

// All returns every registered provider, sorted by name.
func (r *Registry) All() []Provider {
	out := make([]Provider, 0, len(r.providers))
	for _, name := range r.Names() {
		out = append(out, r.providers[name])
	}

	return out
}
