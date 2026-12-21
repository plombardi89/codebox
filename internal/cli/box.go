package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/spf13/cobra"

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
	name string

	// p and box are nil if no provider has the box. In that case cfg is
	// the configuration parsed for the provider selected for creation.
	p   provider.Provider
	cfg provider.Config
	box *provider.Box

	// searched names the providers that were searched, and failed says
	// why each that could not be was not.
	searched []string
	failed   []error

	// Report the selected provider's missing configuration only if we
	// actually need it to create the box. Another provider may have it.
	unconfigured error
}

// notFound returns the error for a box that no provider has: one that says
// where it was looked for, and where it could not be.
func (l *lookup) notFound() error {
	var where string

	if len(l.searched) > 0 {
		names := make([]string, len(l.searched))
		for i, name := range l.searched {
			names[i] = providerName(name)
		}

		where = "Searched: " + strings.Join(names, ", ")
	}

	if len(l.failed) > 0 {
		failures := errors.Join(l.failed...)

		return explain(errors.Join(errNoSuchBox, errNotSearched, failures),
			fmt.Sprintf("Could not complete the search for box %q.", l.name), where,
			failures.Error(), "Restore access to the unavailable providers and retry.")
	}

	if where == "" {
		return explain(errNoSuchBox, "No providers are configured.",
			"Configure Azure or Hetzner, or install rootless Podman. Then run 'codebox ls'.")
	}

	return explain(errNoSuchBox, fmt.Sprintf("Box %q not found.", l.name), where,
		"Run 'codebox ls' to list available boxes.")
}

// searchResult is what one provider answered.
type searchResult struct {
	p   provider.Provider
	cfg provider.Config
	box *provider.Box
	err error
}

// findBox asks every registered provider, at once, for the box name, as the
// command's flags configure each, and returns what they say.
//
// A box is its provider's alone, and found in one, it is that provider's
// box; found in more than one, or in one while another configured here
// could not be searched, which may have it too, it is refused -- unless
// --provider names the one it was found in. Not found, it is no provider's,
// as far as those that could be searched say; lookup.failed says which
// could not. A box an earlier codebox made, or one that two resources of a
// kind claim, is refused outright.
func findBox(cmd *cobra.Command, reg *provider.Registry, name string, log *slog.Logger) (*lookup, error) {
	results, err := searchProviders(cmd, reg, name)
	if err != nil {
		return nil, err
	}

	l := &lookup{name: name}
	requested := stringFlag(cmd, "provider")

	var found []searchResult

	for _, r := range results {
		if r.p.Name() == requested {
			l.cfg = r.cfg
		}

		switch {
		case errors.Is(r.err, provider.ErrNotConfigured):
			if r.p.Name() == requested {
				l.unconfigured = r.err
			}

			log.Debug("provider not configured; not searched", "provider", r.p.Name(), "error", r.err)

		case errors.Is(r.err, provider.ErrLegacy):
			return nil, explain(r.err, fmt.Sprintf("Box %q was created by an older version of codebox.", name),
				fmt.Sprintf("Use that version to run 'codebox rm %s', or delete the box in the %s console.", name, providerName(r.p.Name())))

		case errors.Is(r.err, provider.ErrConflict):
			return nil, operationError("find", name, fmt.Errorf("%s: %w", providerName(r.p.Name()), r.err))

		case r.err != nil:
			l.failed = append(l.failed, fmt.Errorf("%s: %w", providerName(r.p.Name()), r.err))

		default:
			l.searched = append(l.searched, r.p.Name())

			if r.box != nil {
				found = append(found, r)
			}
		}
	}

	chosen := ""
	if cmd.Flags().Changed("provider") {
		chosen = requested
	}

	switch len(found) {
	case 0:
		return l, nil

	case 1:
		l.p, l.cfg, l.box = found[0].p, found[0].cfg, found[0].box

	default:
		names := make([]string, 0, len(found))
		for _, r := range found {
			names = append(names, providerName(r.p.Name()))
		}

		return nil, explain(nil, fmt.Sprintf("More than one provider has a box named %q.", name),
			"Found on: "+strings.Join(names, ", "), "Resolve the duplicate name in the provider consoles before retrying.")
	}

	switch has := l.p.Name(); {
	case chosen != "" && chosen != has:
		return nil, explain(nil, fmt.Sprintf("Box %q is on %s, not %s.", name, providerName(has), providerName(chosen)),
			"Retry with '--provider "+has+"'.")

	case chosen == "" && len(l.failed) > 0:
		failures := errors.Join(l.failed...)

		return nil, explain(errors.Join(errNotSearched, failures),
			fmt.Sprintf("Found box %q on %s, but could not check every provider.", name, providerName(has)),
			failures.Error(), "Restore access or retry with '--provider "+has+"' to select this box.")
	}

	return l, nil
}

// searchProviders looks for name on all providers concurrently, returning
// their answers in provider name order.
func searchProviders(cmd *cobra.Command, reg *provider.Registry, name string) ([]searchResult, error) {
	all := reg.All()
	results := make([]searchResult, len(all))

	for i, p := range all {
		cfg, err := p.ParseConfig(cmd.Flags())
		if err != nil {
			return nil, err
		}

		results[i] = searchResult{p: p, cfg: cfg}
	}

	var wg sync.WaitGroup

	for i := range results {
		r := &results[i]

		wg.Go(func() { r.box, r.err = r.p.Find(cmd.Context(), r.cfg, name) })
	}

	wg.Wait()

	return results, nil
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
