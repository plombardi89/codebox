// Package provider defines the contract cloud backends implement to manage
// codebox VM lifecycles, and a registry for looking them up by name.
package provider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/spf13/pflag"
)

// ErrNotConfigured is returned by Find and List when this machine has no
// way to look for boxes with the provider: no credentials, or no engine.
// Such a provider is not searched, which is not a failed search.
var ErrNotConfigured = errors.New("not configured on this machine")

// SizeUnavailableError describes an unsupported VM selection. The provider
// supplies the flags to change and the original diagnostic for verbose mode.
type SizeUnavailableError struct {
	Size, Region, Hint string
	Reason             string
}

func (e *SizeUnavailableError) Error() string { return e.Reason + ". " + e.Hint }

// ErrLegacy is returned by Find for a box whose resources an earlier codebox
// created, which kept a record of them on the machine that created them.
// This codebox does not act on them: they are deleted with that release, or
// in the cloud's console.
var ErrLegacy = errors.New("the box was created by an earlier codebox")

// ErrConflict is returned by Find for a box that more than one resource of a
// kind claims -- two VMs, say -- whatever made them: two machines that
// created the box at once, or a label copied by hand. Which is the box's is
// not for codebox to guess.
var ErrConflict = errors.New("more than one resource claims to be the box's")

// ErrForeign is returned by a create that needs a name a resource codebox
// did not create for the box already has: it is someone else's, and is not
// touched.
var ErrForeign = errors.New("a resource the box needs the name of is not the box's")

// ErrNeedsCreate is returned by Provider.Up when it finds no VM to resume and
// the request carries no creation inputs.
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
// The caller calls Up again with Request.RejoinKey set, and nothing
// else changed: the VM, and everything on it, is kept, and joined again.
var ErrNeedsJoin = errors.New("the box's VM is not on the tailnet, and must join it again")

// ErrNotOwned is returned when a resource Find found for the box is no
// longer marked as the box's (see OwnedBy) when an operation comes to act on
// it: its labels were changed since.
//
// No operation acts on such a resource, whatever it would do: stopping,
// starting or deleting it would do so to whoever owns it.
var ErrNotOwned = errors.New("a resource found for the box is no longer marked as the box's")

// The statuses of a box, as Find and List report them, but for the
// transitional ones a provider reports as it calls them, such as "starting".
const (
	StatusUp   = "up"
	StatusDown = "down"

	// A provider can keep deleting resources after the command exits.
	StatusDeleting = "deleting"
	StatusFailed   = "failed"

	// StatusIncomplete is a box with some of its resources, but no VM: one
	// whose create was cut short, or whose VM was destroyed to rebuild it.
	// Creating its VM finishes it.
	StatusIncomplete = "incomplete"

	// StatusLegacy and StatusConflict are what List reports for a box Find
	// refuses with ErrLegacy and ErrConflict.
	StatusLegacy   = "legacy"
	StatusConflict = "conflict"
)

// Box is a box as its provider found it, by its resources' labels: there is
// no other record of it. It lives in memory, for one command.
type Box struct {
	Name     string
	Provider string

	// Status is the box's, as its VM's says: StatusUp, StatusDown,
	// StatusIncomplete for a box without one, or the VM's own, while it is
	// changing. A resource group's deletion or failure takes precedence.
	// List also reports StatusLegacy and StatusConflict.
	Status string

	// VMID identifies the box's VM, as its provider does: it is the same for
	// as long as the VM exists, and a VM rebuilt with the same settings gets
	// a new one. Empty means the box has no VM.
	VMID string

	// Image is what the box's VM was created from, if it is known.
	Image string

	// Profile is the profile the box was created with, as its resources'
	// labels record it; empty for none.
	Profile string

	// Resources are the provider's own record of the box's resources: what
	// Find found of them, by kind -- their IDs, or names -- and the settings
	// their labels record. An operation on the box acts on these, and on
	// nothing found since: one that has gone since is gone, and is not
	// looked for again.
	Resources map[string]string
}

// EnsureResources initializes the Resources map if it is nil.
func (b *Box) EnsureResources() {
	if b.Resources == nil {
		b.Resources = make(map[string]string)
	}
}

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

// CreationDetails is implemented by configurations that can describe the
// planned machine without contacting the provider. Only displayable settings
// belong here, never credentials or account identifiers.
type CreationDetails interface {
	CreationDetails(*Box) []Detail
}

type Detail struct{ Label, Value string }

// Request carries everything a provider needs to act on a box.
type Request struct {
	// Box is the box being operated on: as Find found it, or, for a box
	// that does not exist yet, its name and profile alone.
	//
	// A provider records into it what it creates, and the box's status, so
	// that the caller can tell what the box is once the call returns.
	Box *Box

	// Config is the provider's own parsed configuration.
	Config Config

	// Create is nil on resume. Only a request with these inputs may create
	// a missing VM, even if a rejoin supplies an auth key.
	Create *CreateInputs

	// RejoinKey is set only when retrying a resume after ErrNeedsJoin.
	RejoinKey Secret

	// BackgroundDelete permits Delete to return once the provider accepts
	// the request. In that case it sets Box.Status to StatusDeleting.
	BackgroundDelete bool

	// Progress, when set, receives successive steps synchronously.
	Progress func(string)
}

// Step starts a new operation after the preceding one succeeded. The caller
// ends the last step with the provider method's result.
func (r Request) Step(label string) {
	if r.Progress != nil {
		r.Progress(label)
	}
}

// CreateInputs are what the provider needs to set up a new VM or container.
type CreateInputs struct {
	AuthKey  Secret
	Packages []string
}

// Provider manages the lifecycle of a box on one cloud backend.
//
// A box has no record but its resources: Find finds them, by the labels
// that mark them as the box's, and every other operation acts on what it
// found, after checking each resource still is the box's (ErrNotOwned) --
// never on something found since. Only a create looks for more: for what it
// is about to create, which another resource may already have the name of
// (ErrForeign).
//
// Every box is reached over the tailnet alone: a box with a public address
// has a cloud firewall that denies all inbound traffic.
type Provider interface {
	// Name returns the identifier this provider is registered under.
	Name() string

	// RegisterFlags adds the provider's command-line flags. Implementations
	// must namespace flags with their own name, e.g. --azure-vm-size, so
	// that every provider's flags can coexist on one command.
	RegisterFlags(fs *pflag.FlagSet)

	// ParseConfig reads this provider's flags into a typed configuration.
	// Flags of the provider's that fs does not have take their defaults.
	ParseConfig(fs *pflag.FlagSet) (Config, error)

	// Find returns the box called name, in the account cfg names, as its
	// resources there say, or nil if it has none there. It returns
	// ErrNotConfigured if this machine cannot look, ErrLegacy for a box an
	// earlier codebox created, and ErrConflict for one that more than one
	// resource of a kind claims.
	Find(ctx context.Context, cfg Config, name string) (*Box, error)

	// List returns every box in the account cfg names, as Find would find
	// it, with StatusLegacy for a box Find refuses with ErrLegacy, and
	// StatusConflict for one it refuses with ErrConflict, sorted by name. It
	// returns ErrNotConfigured if this machine cannot look.
	List(ctx context.Context, cfg Config) ([]*Box, error)

	// Up starts the box's VM if it has one, or creates it, and whatever
	// else of the box is missing, if req.Create is set. It returns
	// ErrNeedsCreate if a VM must be created but req.Create is nil.
	Up(ctx context.Context, req Request) error

	// Down stops the box, leaving its resources in place. It is idempotent:
	// stopping a box that is already stopped, or has no VM, succeeds, and
	// still releases anything a stopped VM keeps billing for.
	Down(ctx context.Context, req Request) error

	// Delete removes all of the box's resources, and clears its record of
	// each one it removes. See Request.BackgroundDelete for asynchronous deletion.
	Delete(ctx context.Context, req Request) error

	// DestroyVM deletes only the VM and its boot disk, leaving networks,
	// keys and other infrastructure intact so a later Up can recreate the
	// VM with fresh settings.
	DestroyVM(ctx context.Context, req Request) error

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

// DeleteWarner is implemented by a provider whose Delete deletes more than
// what it found of a box -- a container of resources, whatever is in it --
// to say what, before the user confirms it.
type DeleteWarner interface {
	// DeleteWarning says what deleting box deletes besides what was found
	// of it, or "" if nothing.
	DeleteWarning(box *Box) string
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
		return nil, fmt.Errorf("unknown provider %q. Choose one of: %s", name, strings.Join(r.Names(), ", "))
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
