package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/config"
	"github.com/plombardi89/codebox/internal/lock"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/terminal"
)

// errNoSuchBox reports a box that no provider configured here has.
var errNoSuchBox = errors.New("no such codebox")

// errNotSearched reports that a provider configured here could not be
// searched for a box, so whether it has the box is not known.
var errNotSearched = errors.New("a provider could not be searched")

// lookup is what findBox learned of a box from every provider.
type lookup struct {
	boxName string

	// The discovered instance, or the selected one for a new box.
	provider.Instance
	file    *config.File
	secrets provider.Secrets
	box     *provider.Box

	// searched names the providers that were searched, and failed says
	// why each that could not be was not.
	searched []string
	failed   []error

	// An explicit selection can override another account's lookup failure,
	// never a failure of the selected account itself.
	selectedErr error
}

// notFound returns the error for a box that no provider has: one that says
// where it was looked for, and where it could not be.
func (l *lookup) notFound() error {
	var where string

	if len(l.searched) > 0 {
		where = "Searched: " + strings.Join(l.searched, ", ")
	}

	if len(l.failed) > 0 {
		failures := errors.Join(l.failed...)

		return explain(errors.Join(errNoSuchBox, errNotSearched, failures),
			fmt.Sprintf("Could not complete the search for box %q.", l.boxName), where,
			failures.Error(), "Restore access to the unavailable providers and retry.")
	}

	if where == "" {
		return explain(errNoSuchBox, "No providers are configured.",
			"Configure Azure or Hetzner, or install rootless Podman. Then run 'codebox ls'.")
	}

	return explain(errNoSuchBox, fmt.Sprintf("Box %q not found.", l.boxName), where,
		"Run 'codebox ls' to list available boxes.")
}

// A default affects only creation. It cannot opt out of the safeguards for
// ambiguous or incomplete discovery.
func findBox(cmd *cobra.Command, reg *provider.Registry, dir, name string, log *slog.Logger) (*lookup, error) {
	d, err := resolveProviders(cmd, reg, dir)
	if err != nil {
		return nil, err
	}

	d.search(cmd, name)
	l := &lookup{boxName: name, file: d.file, secrets: d.secrets}

	var found []string

	for _, a := range d.accounts {
		selected, match := a.instance(d.selected)
		if match && l.box == nil {
			l.Instance = selected
			l.selectedErr = a.err
		}

		switch {
		case !d.named && errors.Is(a.err, provider.ErrNotConfigured):
			log.Debug("provider not configured; not searched", "provider", d.describe(a), "error", a.err)
		case errors.Is(a.err, provider.ErrConflict):
			return nil, operationError("find", name, fmt.Errorf("%s: %w", d.describe(a), a.err))
		case a.err != nil:
			l.failed = append(l.failed, fmt.Errorf("%s: %w", d.describe(a), a.err))
		default:
			l.searched = append(l.searched, d.describe(a))
			if len(a.boxes) != 0 {
				l.box = a.boxes[0]
				l.Instance = a.resolve(l.box.Instance)
				found = append(found, d.label(l.Name))
			}
		}
	}

	if len(found) > 1 {
		slices.Sort(found)

		return nil, explain(nil, fmt.Sprintf("More than one provider has a box named %q.", name),
			"Found on: "+strings.Join(found, ", "), "Resolve the duplicate name in the provider consoles before retrying.")
	}

	if l.box == nil && cmd.Name() == "up" && l.Backend == nil {
		if len(d.accounts) == 0 {
			return nil, errors.New("no providers configured; run 'codebox config provider add --help' to add one")
		}

		return nil, explain(nil, "No default provider is configured.", "Select an instance with --provider or run 'codebox config set default-provider <name>'.")
	}

	if d.bound != nil && (l.box != nil || cmd.Name() == "up") {
		if _, ok := d.bound.instance(l.Name); !ok {
			return nil, errors.New("--azure-subscription-id does not match the selected provider; check 'codebox config list'")
		}
	}

	if l.box == nil {
		return l, nil
	}

	explicit := cmd.Flags().Changed("provider")
	switch has := l.Name; {
	case explicit && d.selected != has:
		return nil, explain(nil, fmt.Sprintf("Box %q is on %s, not %s.", name, d.label(has), d.label(d.selected)),
			"Retry with '--provider "+has+"'.")

	case !explicit && len(l.failed) > 0:
		failures := errors.Join(l.failed...)

		return nil, explain(errors.Join(errNotSearched, failures),
			fmt.Sprintf("Found box %q on %s, but could not check every provider.", name, d.label(has)),
			failures.Error(), "Restore access or retry with '--provider "+has+"' to select this box.")
	}

	return l, nil
}

// requireBox returns the box l found, or the error that it found none.
func (l *lookup) requireBox() error {
	if l.box == nil {
		return l.notFound()
	}

	return nil
}

// lockBox takes a box's lock, failing at once if another codebox process
// holds it. The returned release logs a failure to unlock; it may be called
// early, and again by a deferred call.
func lockBox(name string, log *slog.Logger) (release func(), err error) {
	unlock, err := lock.Box(name)
	if errors.Is(err, lock.ErrLocked) {
		return nil, explain(err, fmt.Sprintf("Another command is using box %q.", name), "Wait for it to finish, then retry.")
	}

	if err != nil {
		return nil, err
	}

	return sync.OnceFunc(func() {
		if err := unlock(); err != nil {
			log.Warn("releasing box lock", "error", err)
		}
	}), nil
}

// operationError gives the same recovery guidance for a provider refusal
// across commands. In particular, never suggest retrying a destructive
// command while ownership is in doubt.
func operationError(action, name string, err error) error {
	if size, ok := errors.AsType[*provider.SizeUnavailableError](err); ok {
		return explain(err, "VM size unavailable.",
			fmt.Sprintf("Size    %s\nRegion  %s", terminal.Line(size.Size), terminal.Line(size.Region)), size.Hint)
	}

	switch {
	case errors.Is(err, provider.ErrNotOwned):
		return explain(err, fmt.Sprintf("Cannot verify resource ownership for box %q.", name), err.Error(),
			"Run 'codebox ls' and check the resource labels before retrying.")

	case errors.Is(err, provider.ErrForeign):
		return explain(err, fmt.Sprintf("A resource needed for box %q already exists.", name), err.Error(),
			"Choose another box name.")

	case errors.Is(err, provider.ErrConflict):
		return explain(err, fmt.Sprintf("Conflicting resources for box %q.", name), err.Error(),
			"Run 'codebox ls' and resolve the conflict before retrying.")
	case action == "delete":
		return explain(err, fmt.Sprintf("Could not confirm deletion of box %q.", name), err.Error(),
			fmt.Sprintf("Check 'codebox ls'. If the provider still lists the box, retry 'codebox rm %s --wait'.", name))
	}

	return explain(err, fmt.Sprintf("Could not %s box %q.", action, name), err.Error())
}
