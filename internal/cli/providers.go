package cli

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/config"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// One instance per set of defaults, one query per account. Never use an
// alias read from a resource to look up a different account's credentials.
type account struct {
	instances []provider.Instance
	boxes     []*provider.Box
	err       error
}

func (a *account) instance(name string) (provider.Instance, bool) {
	for _, i := range a.instances {
		if i.Name == name {
			return i, true
		}
	}

	return provider.Instance{}, false
}

// A recorded name may have been removed or reassigned. Resolve it only
// within the account that answered, without rewriting the resource label.
func (a *account) resolve(recorded string) provider.Instance {
	if i, ok := a.instance(recorded); ok {
		return i
	}

	return a.instances[0] // sorted by name, independent of the creation default
}

func (a *account) names() []string {
	names := make([]string, 0, len(a.instances))
	for _, i := range a.instances {
		names = append(names, i.Name)
	}

	return names
}

type discovery struct {
	secrets  provider.Secrets
	accounts []*account
	named    bool
	selected string   // explicit choice, otherwise the default for new boxes only
	bound    *account // optional explicit subscription constraint
	tag      string
}

func (d *discovery) label(name string) string {
	if d.named {
		return name
	}

	return providerName(name)
}

func (d *discovery) describe(a *account) string {
	if !d.named {
		return d.label(a.instances[0].Name)
	}

	return strings.Join(a.names(), ", ")
}

func resolveProviders(cmd *cobra.Command, reg *provider.Registry, dir string) (*discovery, error) {
	f, err := config.Load(dir)
	if err != nil {
		return nil, err
	}

	d := &discovery{named: f != nil, tag: tailnet.Tag(), secrets: make(provider.Secrets)}

	names := reg.Names()
	if f != nil {
		names = f.Names()
		d.selected = f.DefaultName()
		d.tag = configuredTag(f.Tailnets[f.TailnetDefault()]["tag"])
	} else if cmd.Name() == "up" {
		d.selected = hetzner.Name
	}

	if cmd.Flags().Changed("provider") {
		d.selected = stringFlag(cmd, "provider")
		if !slices.Contains(names, d.selected) {
			return nil, explain(nil, fmt.Sprintf("Provider %q is not configured.", d.selected),
				"Available providers: "+strings.Join(names, ", "), "Run 'codebox config list' to see providers.")
		}
	}

	// All active aliases and an explicit subscription constraint share the
	// same snapshot, even if the CLI's default changes during discovery.
	active := sync.OnceValues(func() (string, error) { return azure.CurrentSubscription(cmd.Context()) })

	var subscription string
	if d.named && cmd.Flags().Changed("azure-subscription-id") {
		subscription = stringFlag(cmd, "azure-subscription-id")
		switch subscription {
		case "":
			return nil, errors.New("--azure-subscription-id must not be empty")
		case azure.ActiveSubscription:
			subscription, err = active()
			if err != nil {
				return nil, err
			}
		}
	}

	byAccount := make(map[provider.AccountKey]*account)

	for _, name := range names {
		kind := name

		var settings provider.Settings
		if f != nil {
			settings = f.Providers[name]
			kind = settings["type"]
		}

		backend, err := reg.Get(kind)
		if err != nil {
			return nil, err
		}

		cfg, err := backend.ParseConfig(cmd.Flags(), settings, d.secrets)
		if err != nil {
			return nil, fmt.Errorf("provider %q: %w", name, err)
		}

		// Resolve before grouping so active and fixed aliases of one
		// subscription are queried once. A failure affects only active aliases.
		var accountErr error

		if az, ok := cfg.(*azure.Config); ok && az.UseCLI {
			id, err := active()
			if err != nil {
				accountErr = err
			} else {
				az.SubscriptionID = id
			}
		}

		instance := provider.Instance{Name: name, Backend: backend, Config: cfg}
		key := instance.AccountKey()

		a := byAccount[key]
		if a == nil {
			a = &account{err: accountErr}
			byAccount[key] = a
			d.accounts = append(d.accounts, a)
		}

		a.instances = append(a.instances, instance)
	}

	if subscription != "" {
		match := byAccount[provider.AccountKey{Kind: azure.Name, ID: strings.ToLower(subscription)}]
		if match == nil {
			return nil, errors.New("--azure-subscription-id does not match a configured Azure provider")
		}

		d.bound = match
		if cmd.Name() == "ls" {
			d.accounts = []*account{match}
		} else if _, ok := match.instance(d.selected); !ok && cmd.Flags().Changed("provider") {
			return nil, errors.New("--azure-subscription-id conflicts with the provider selection; use --provider with the matching instance")
		}
	}

	return d, nil
}

// Query all accounts concurrently but process their results in name order.
// An empty box name means listing. A missing credential is only silently
// skipped for implicit providers when no configuration file exists.
func (d *discovery) search(cmd *cobra.Command, name string) {
	// An explicit choice may select the credentials for a shared account.
	// The creation default must not affect which credentials discovery uses.
	var explicit string
	if cmd.Flags().Changed("provider") {
		explicit = d.selected
	}

	var wg sync.WaitGroup

	for _, a := range d.accounts {
		if a.err != nil {
			continue
		}

		wg.Go(func() {
			i := a.resolve(explicit)
			if name == "" {
				a.boxes, a.err = i.Backend.List(cmd.Context(), i.Config)
			} else {
				var b *provider.Box

				b, a.err = i.Backend.Find(cmd.Context(), i.Config, name)
				if b != nil {
					a.boxes = []*provider.Box{b}
				}
			}
		})
	}

	wg.Wait()
}

func configuredTag(tag string) string {
	return cmp.Or(os.Getenv(tailnet.TagEnv), tag, tailnet.DefaultTag)
}

func connectionTag(dir string) (string, error) {
	if tag := os.Getenv(tailnet.TagEnv); tag != "" {
		return tag, nil
	}

	f, err := config.LoadTailnets(dir)
	if err != nil {
		return "", err
	}

	return configuredTag(f.Tailnets[f.TailnetDefault()]["tag"]), nil
}
