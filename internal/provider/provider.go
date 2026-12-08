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

// ErrNeedsCreate is returned by Provider.Up when it finds no VM to resume and
// the request carries no cloud-init document to create one with.
//
// Resuming a box needs neither a Tailscale auth key nor a profile, so the
// caller does not prepare them -- until the provider reports that the VM is
// gone, at which point the caller builds a full create request and calls Up
// again.
var ErrNeedsCreate = errors.New("the box has no VM to resume and must be created")

// ErrNeedsJoin is returned by Provider.Up when the box's VM exists but is not
// on the tailnet -- it never joined, or its machine was removed from the
// tailnet -- and the request carries no auth key to join it with.
//
// The caller calls Up again with Request.TailscaleAuthKey set, and nothing
// else changed: the VM, and everything on it, is kept, and joined again.
var ErrNeedsJoin = errors.New("the box's VM is not on the tailnet, and must join it again")

// ErrNotOwned is returned when a cloud resource the box's state records
// exists but is not marked as the box's (see OwnedBy): it belongs to another
// box, such as one of the same name on another machine that took its name
// after the box's own was deleted, or carries no marks at all.
//
// No operation acts on such a resource, whatever it would do: stopping,
// starting or deleting it, or changing its firewall, would do so to whoever
// owns it.
var ErrNotOwned = errors.New("a cloud resource recorded for the box is not marked as the box's")

// ErrNothingFound is returned when none of the cloud resources the box's
// state records exist.
//
// That is what a box looks like when the provider's credentials are for
// another account -- a Hetzner project or Azure subscription that is not the
// box's -- as much as when its resources were deleted out of band, and the
// two cannot be told apart. Taking it as "the box is gone" would have 'up'
// create a duplicate VM and 'rm' forget one that is still running, so no
// operation does: it is for the caller to decide, and for the user.
//
// A request that creates the box's VM is the exception: it creates whatever
// of the box is missing, which is how a box is deliberately created afresh.
var ErrNothingFound = errors.New("none of the box's recorded cloud resources exist")

// Secret wraps a credential so it cannot be logged by accident.
//
// Secret implements fmt.Formatter, fmt.Stringer and slog.LogValuer so that
// even a direct interpolation renders as a placeholder, whatever the verb;
// the value is only reachable through Reveal, which reads as deliberate at
// the call site.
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
	// on every path, including cancellation -- and, through Checkpoint,
	// while the method runs.
	Box *state.Box

	// Checkpoint, if set, persists Box as it is now. The caller holds the
	// box's lock throughout the call, so it may save the box's state at any
	// time.
	//
	// The caller's own save, once the method returns, does not happen if the
	// process is killed (SIGKILL) first. So a create calls it, through
	// SaveCheckpoint, as soon as it has recorded something a later command
	// needs to find what it made -- the account it makes it in, a resource's
	// ID -- and before it changes anything else in the cloud. A later 'rm'
	// then looks where the box's resources are, not, say, in the account the
	// environment names, finding nothing and forgetting a billed VM.
	Checkpoint func() error

	// Config is the provider's own parsed configuration.
	Config Config

	// SSHPublicKey is installed into the VM's authorized_keys.
	SSHPublicKey string

	// KeyID identifies the box's key pair (see KeyID), and is how a
	// provider tells the box's cloud resources from any others: every
	// resource it creates is marked with it, and it checks the mark before
	// acting on one. Box names are unique only per data directory, so a box
	// on another machine can share the name, and its resources the names
	// derived from it.
	//
	// The caller sets it for every request, and a provider refuses one
	// without a valid ID (see RequireKeyID) rather than guess.
	KeyID string

	// SSHPrivateKey is supplied only by providers that escrow it, such as
	// Azure storing it in Key Vault for cross-machine discovery.
	SSHPrivateKey Secret

	// UserData is the rendered cloud-init document. It embeds bootstrap
	// credentials, so it is treated as a secret.
	//
	// It is empty when resuming an existing box. A provider that then finds
	// it must create a VM returns ErrNeedsCreate instead.
	UserData Secret

	// TailscaleAuthKey is the auth key a tailnet box joins the tailnet with,
	// and ExtraPackages the packages of its profile, for a provider that sets
	// a box up itself rather than with UserData. They are set with UserData,
	// and empty when resuming a box -- but for the key, after ErrNeedsJoin;
	// the key is empty too for a box that does not join the tailnet.
	TailscaleAuthKey Secret
	ExtraPackages    []string

	// AllowedSSHCIDRs lists the source ranges permitted to reach the box's
	// SSH port from the public internet.
	//
	// Empty means deny all, which is the default: boxes are reached over
	// Tailscale, and public access is a deliberate break-glass action.
	AllowedSSHCIDRs []string
}

// SaveCheckpoint persists the box as it is now through r.Checkpoint, if the
// caller set one; a request without one has nothing to call. A provider
// that gets an error from it stops: going on would change the cloud with
// the record of what it changed so far unsaved.
func (r Request) SaveCheckpoint() error {
	if r.Checkpoint == nil {
		return nil
	}

	if err := r.Checkpoint(); err != nil {
		return fmt.Errorf("saving the state of box %q: %w", r.Box.Name, err)
	}

	return nil
}

// Provider manages the lifecycle of a box on one cloud backend.
//
// Every operation on a box's resources first checks them, before it acts on
// any: that the request identifies the box (ErrNoKeyID), that each resource
// the box's state records is marked as the box's (ErrNotOwned), and that not
// all of them are gone (ErrNothingFound). It also finds what a forced exit
// during a create left unrecorded, by the marks that show it is the box's,
// and records it.
//
// A provider whose boxes have a cloud firewall also implements FirewallStore.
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

	// Down stops the box, leaving its resources in place. It is idempotent:
	// the CLI calls it whatever the box's recorded status, so stopping a box
	// that is already stopped, or has no VM, must succeed, and must still
	// release anything a stopped VM keeps billing for.
	Down(ctx context.Context, req Request) error

	// Delete removes all remote resources belonging to the box, and clears
	// the record of each one it removes.
	Delete(ctx context.Context, req Request) error

	// DestroyVM deletes only the VM and its boot disk, leaving networks,
	// keys and other infrastructure intact so a later Up can recreate the
	// VM with fresh cloud-init configuration.
	DestroyVM(ctx context.Context, req Request) error

	// Status refreshes the box's status and network details from the cloud.
	// For a box with no VM it returns an error wrapping ErrNeedsCreate.
	Status(ctx context.Context, req Request) error

	// CheckRebuild tells, before a box's VM is destroyed, whether it can be
	// rebuilt as req, the request the new VM will be created with, asks.
	//
	// 'up --recreate' destroys the VM and its boot disk before creating the
	// new one. A request the provider would refuse only when it creates the
	// VM -- a server type that does not exist, a region the box's other
	// resources cannot follow -- would otherwise leave the box with no VM
	// at all. CheckRebuild changes nothing, and returns the error Up would,
	// explaining what to do differently.
	CheckRebuild(ctx context.Context, req Request) error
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

	// KeyID is the key ID the box's cloud resources are marked with (see
	// OwnerLabels). The caller checks it is the ID of PrivateKey's pair:
	// with any other key, every command would refuse the box's resources as
	// not its own.
	KeyID string
}

// KeyEscrower is implemented by providers that store a box's SSH private key
// in a managed secret store, so the box can be adopted from another machine.
//
// It is separate from Discoverer: "can enumerate a user's boxes" and "wants
// the private key" are different capabilities, and using one as a proxy for
// the other would silently do the wrong thing for a provider that supports
// only one of them.
type KeyEscrower interface {
	// EscrowsPrivateKey reports whether Request.SSHPrivateKey must be
	// populated for this provider.
	EscrowsPrivateKey() bool
}

// TailscaleSSH is implemented by a provider whose tailnet boxes run Tailscale
// SSH: tailscaled answers SSH on the box's tailnet address, on port 22, and
// logs the connecting tailnet machine in as the tailnet policy allows, with
// no key. codebox reaches such a box that way, and offers it no key.
//
// Tailscale SSH answers as soon as the box joins the tailnet, which can be
// long before the box has finished booting, so its answering says less about
// a box's readiness than sshd's does.
type TailscaleSSH interface {
	// UsesTailscaleSSH reports whether the provider's tailnet boxes are
	// reached with Tailscale SSH rather than with the box's key.
	UsesTailscaleSSH() bool
}

// SelfProvisioner is implemented by a provider that sets a box up itself,
// from internal/boxsetup, rather than with Request.UserData, which tells it
// only that a request creates the box. The document then goes to no cloud's
// API, whose limit on its size does not apply.
type SelfProvisioner interface {
	// ProvisionsBoxes reports whether the provider sets boxes up itself.
	ProvisionsBoxes() bool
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

// MustRegister adds a provider. A duplicate name is a programming error in
// start-up wiring, so it panics: a silent overwrite would make a duplicate
// registration impossible to notice.
func (r *Registry) MustRegister(p Provider) {
	name := p.Name()
	if _, exists := r.providers[name]; exists {
		panic(fmt.Sprintf("provider %q is already registered", name))
	}

	r.providers[name] = p
}

// Get returns a registered provider by name.
func (r *Registry) Get(name string) (Provider, error) {
	p, ok := r.providers[name]
	if !ok {
		return nil, fmt.Errorf("unknown provider %q: valid providers are %v", name, r.Names())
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
