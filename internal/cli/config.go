package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/config"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/terminal"
)

func newConfigCmd(reg *provider.Registry, dir *string) *cobra.Command {
	cmd := &cobra.Command{
		Use: "config", Short: "Manage local provider instances and defaults",
		Long: "Manage local provider instances and defaults. When config.yaml exists,\n" +
			"codebox searches only the providers in that file. Use environment variable\n" +
			"names for credentials. Configuration commands never contact providers.",
		Example: "  codebox config provider add work --type azure --azure-subscription-id active\n" +
			"  codebox config set default-provider work\n" +
			"  codebox config set providers.work.location canadacentral\n" +
			"  codebox config get providers.work.location",
	}
	providers := &cobra.Command{Use: "provider", Short: "Manage provider instances"}
	add := &cobra.Command{
		Use: "add <instance>", Short: "Add a named provider to config.yaml", Args: instanceArg,
		Example: "  codebox config provider add work --type azure --azure-subscription-id <id>\n" +
			"  codebox config provider add personal --type hetzner --token env://PERSONAL_HCLOUD_TOKEN\n" +
			"  codebox config provider add local --type podman",
		RunE: func(cmd *cobra.Command, args []string) error {
			settings := provider.Settings{"type": stringFlag(cmd, "type")}

			var wrong string

			cmd.LocalNonPersistentFlags().VisitAll(func(flag *pflag.Flag) {
				if !flag.Changed || flag.Name == "type" {
					return
				}

				key := flag.Name
				if key != "token" && key != "tailnet" {
					var ok bool

					key, ok = strings.CutPrefix(key, settings["type"]+"-")
					if !ok {
						wrong = flag.Name
						return
					}
				}

				settings[key] = flag.Value.String()
			})

			if wrong != "" {
				return fmt.Errorf("--%s does not apply to the selected provider type", wrong)
			}

			return config.Update(cmd.Context(), *dir, func(f *config.File) error {
				if _, ok := f.Providers[args[0]]; ok {
					return fmt.Errorf("provider %q already exists", args[0])
				}

				f.Providers[args[0]] = settings

				return nil
			})
		},
	}
	add.Flags().String("type", "", "provider type: "+strings.Join(reg.Names(), ", "))

	if err := add.MarkFlagRequired("type"); err != nil {
		panic(err)
	}

	if err := add.RegisterFlagCompletionFunc("type", cobra.FixedCompletions(reg.Names(), cobra.ShellCompDirectiveNoFileComp)); err != nil {
		panic(err)
	}

	add.Flags().String("token", "", "Hetzner token reference (default env://HCLOUD_TOKEN)")
	addTailnetFlag(add)
	registerProviderFlags(add, reg)
	add.ValidArgsFunction = cobra.NoFileCompletions

	providers.AddCommand(add, &cobra.Command{
		Use: "remove <instance>", Short: "Remove a local instance without deleting any boxes", Args: instanceArg,
		ValidArgsFunction: completeProviderNames(reg),
		RunE: func(cmd *cobra.Command, args []string) error {
			return config.Update(cmd.Context(), *dir, func(f *config.File) error {
				if f.Default == args[0] {
					return errors.New("select another default or run 'codebox config unset default-provider' first")
				}

				if f.Providers[args[0]] == nil {
					return fmt.Errorf("provider %q is not configured", args[0])
				}

				delete(f.Providers, args[0])

				return nil
			})
		},
	})

	cmd.AddCommand(providers, newConfigTailnetCmd(dir), &cobra.Command{
		Use: "path", Short: "Print the configuration file path", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), config.Path(*dir))
			return err
		},
	})

	for _, spec := range []struct {
		use, short string
		args       int
	}{
		{"list", "List local provider settings without contacting providers", 0},
		{"validate", "Validate config.yaml locally", 0},
		{"get <key>", "Print a stored setting", 1},
		{"set <key> <value>", "Set a default or an instance setting", 2},
		{"unset <key>", "Remove a setting", 1},
	} {
		cmd.AddCommand(&cobra.Command{
			Use: spec.use, Short: spec.short, Args: cobra.ExactArgs(spec.args),
			RunE: func(cmd *cobra.Command, args []string) error {
				return runConfig(cmd, args, *dir, reg)
			},
		})
	}

	return cmd
}

func newConfigTailnetCmd(dir *string) *cobra.Command {
	cmd := &cobra.Command{Use: "tailnet", Short: "Manage Tailscale networks"}
	add := &cobra.Command{
		Use: "add <tailnet>", Short: "Add a named tailnet", Args: instanceArg,
		Example: "  codebox config tailnet add work --domain example.ts.net --auth-key env://WORK_TAILSCALE_AUTHKEY",
		RunE: func(cmd *cobra.Command, args []string) error {
			return config.Update(cmd.Context(), *dir, func(f *config.File) error {
				name := args[0]
				if f.Tailnets[name] != nil {
					return fmt.Errorf("tailnet %q already exists", name)
				}

				n := provider.Settings{"domain": stringFlag(cmd, "domain")}
				for _, field := range []string{"tag", "auth-key"} {
					if cmd.Flags().Changed(field) {
						n[field] = stringFlag(cmd, field)
					}
				}

				f.Tailnets[name] = n

				return nil
			})
		},
	}
	add.Flags().String("domain", "", "tailnet MagicDNS suffix (required)")
	add.Flags().String("tag", "", "required box tag (default tag:codebox)")
	add.Flags().String("auth-key", "", "auth key reference (default env://TAILSCALE_AUTHKEY)")
	cmd.AddCommand(add, &cobra.Command{
		Use: "remove <tailnet>", Short: "Remove an unreferenced tailnet from config.yaml", Args: instanceArg,
		ValidArgsFunction: completeTailnets,
		RunE: func(cmd *cobra.Command, args []string) error {
			return config.Update(cmd.Context(), *dir, func(f *config.File) error {
				if f.Tailnets[args[0]] == nil {
					return fmt.Errorf("tailnet %q is not configured", args[0])
				}

				delete(f.Tailnets, args[0]) // Update validates remaining references.

				return nil
			})
		},
	})

	return cmd
}

func instanceArg(cmd *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return err
	}

	if !provider.ValidInstanceName(args[0]) {
		return fmt.Errorf("invalid %s name %q: use lowercase letters, digits and internal hyphens", cmd.Parent().Name(), args[0])
	}

	return nil
}

func runConfig(cmd *cobra.Command, args []string, dir string, reg *provider.Registry) error {
	if cmd.Name() == "set" || cmd.Name() == "unset" {
		var value string
		if cmd.Name() == "set" {
			value = args[1]
			if value == "" {
				return errors.New("empty value; use 'codebox config unset <key>' instead")
			}
		}

		return config.Update(cmd.Context(), dir, func(f *config.File) error { return f.Set(args[0], value) })
	}

	f, err := config.Load(dir)
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	if f == nil {
		if cmd.Name() != "list" {
			return fmt.Errorf("no configuration file at %s", config.Path(dir))
		}

		if _, err := fmt.Fprintln(out, "No config.yaml. Using built-in providers."); err != nil {
			return err
		}

		f = &config.File{Default: hetzner.Name, Providers: make(map[string]provider.Settings)}
		for _, name := range reg.Names() {
			f.Providers[name] = provider.Settings{"type": name}
		}
	}

	switch cmd.Name() {
	case "get":
		value, err := f.Get(args[0])
		if err != nil {
			return err
		}

		_, err = fmt.Fprintln(out, value)

		return err
	case "validate":
		_, err = fmt.Fprintln(out, "Configuration is valid.")
		return err
	default:
		return printConfig(out, f, reg)
	}
}

func printConfig(out io.Writer, f *config.File, reg *provider.Registry) error {
	w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintf(w, "Default provider\t%s\nDefault tailnet\t%s\n\nPROVIDER\tTYPE\tLOCATION\tSIZE\tIMAGE\tACCOUNT\tTAILNET\n",
		dash(f.DefaultName()), dash(f.TailnetDefault())); err != nil {
		return err
	}

	flags := pflag.NewFlagSet("", pflag.ContinueOnError)
	for _, backend := range reg.All() {
		backend.RegisterFlags(flags)
	}

	for _, name := range f.Names() {
		p := f.Providers[name]
		kind := p["type"]
		get := func(key string) string {
			if p[key] != "" {
				return p[key]
			}

			if flag := flags.Lookup(kind + "-" + key); flag != nil {
				return flag.DefValue
			}

			return "-"
		}

		size, source := get("vm-size"), "-"

		switch kind {
		case azure.Name:
			switch p["subscription-id"] {
			case azure.ActiveSubscription:
				source = "active (az)"
			case "":
				source = "AZURE_SUBSCRIPTION_ID"
			default:
				source = "fixed"
			}
		case hetzner.Name:
			size = get("server-type")
			source = cmp.Or(p["token"], "env://"+hetzner.DefaultTokenEnv)
		}

		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", name, kind, get("location"), size, get("image"), source, dash(cmp.Or(p["tailnet"], f.TailnetDefault()))); err != nil {
			return err
		}
	}

	if len(f.Tailnets) > 0 {
		if _, err := fmt.Fprintln(w, "\nTAILNET\tDOMAIN\tTAG\tAUTH KEY"); err != nil {
			return err
		}

		for _, name := range f.TailnetNames() {
			n := f.Tailnets[name]
			if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, n["domain"], terminal.Line(configuredTag(n["tag"])), cmp.Or(n["auth-key"], "env://TAILSCALE_AUTHKEY")); err != nil {
				return err
			}
		}
	}

	return w.Flush()
}
