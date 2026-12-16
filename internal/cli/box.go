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
	where := "no provider is configured on this machine"
	if len(l.searched) > 0 {
		where = "searched " + strings.Join(l.searched, ", ")
	}

	err := fmt.Errorf("%w %q (%s; 'codebox ls' lists the boxes there are)", errNoSuchBox, l.name, where)

	if len(l.failed) > 0 {
		err = fmt.Errorf("%w; and %w: %w", err, errNotSearched, errors.Join(l.failed...))
	}

	return err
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
			return nil, fmt.Errorf("%s: %w; this codebox does not act on it: delete it with the earlier "+
				"release ('codebox rm %s'), or in the %s console", r.p.Name(), r.err, name, r.p.Name())

		case errors.Is(r.err, provider.ErrConflict):
			return nil, fmt.Errorf("%s: %w", r.p.Name(), r.err)

		case r.err != nil:
			l.failed = append(l.failed, fmt.Errorf("%s: %w", r.p.Name(), r.err))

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
			names = append(names, r.p.Name())
		}

		return nil, fmt.Errorf("%s each have a box called %q; codebox does not guess which is meant: delete "+
			"the one that is not in its provider's console", strings.Join(names, " and "), name)
	}

	switch has := l.p.Name(); {
	case chosen != "" && chosen != has:
		return nil, fmt.Errorf("box %q is a %s box, not %s", name, has, chosen)

	case chosen == "" && len(l.failed) > 0:
		return nil, fmt.Errorf("box %q is a %s box, but %w, and may have a box of that name too: %w; pass "+
			"--provider %s to act on %s's", name, has, errNotSearched, errors.Join(l.failed...), has, has)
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
	if err != nil {
		return nil, err
	}

	return sync.OnceFunc(func() {
		if err := unlock(); err != nil {
			log.Warn("releasing box lock", "error", err)
		}
	}), nil
}

// explainRefusal adds to a provider's refusal to act on a box's resources
// why it refused and what the user can do about it. Every command that acts
// on a box's resources reports one this way.
func explainRefusal(name string, err error) error {
	switch {
	case errors.Is(err, provider.ErrNotOwned):
		return fmt.Errorf("%w; it was relabeled, or deleted and its name taken, since the box was looked up: "+
			"codebox has left it alone. Run 'codebox ls', and the command again", err)

	case errors.Is(err, provider.ErrForeign):
		return fmt.Errorf("%w; choose another name for the box", err)

	case errors.Is(err, provider.ErrConflict):
		return fmt.Errorf("%w; 'codebox ls' shows box %s as it is now", err, name)
	}

	return err
}
