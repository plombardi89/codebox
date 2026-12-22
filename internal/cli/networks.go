package cli

import (
	"cmp"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/config"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

var errWrongTailnet = errors.New("wrong tailnet")

// The local alias and credentials can change. Only the recorded domain and
// stable ID may identify the network of an existing box.
type network struct {
	provider.Network
	tag, keyEnv string
}

func networkForUp(cmd *cobra.Command, found *lookup) (network, error) {
	f := found.file
	if found.box != nil {
		return selectNetwork(cmd, f, found.box.Network, "")
	}

	preferred := cmp.Or(f.Providers[found.Name]["tailnet"], f.TailnetDefault())

	return selectNetwork(cmd, f, provider.Network{}, preferred)
}

// A first connection on another machine has no cloud metadata. With more
// than one configured network require an explicit choice, never a guess
// based on a matching hostname or the default for new boxes.
func connectionNetwork(cmd *cobra.Command, dir, name string) (network, error) {
	f, err := config.LoadTailnets(dir)
	if err != nil {
		return network{}, err
	}

	domain, id, err := sshconfig.BoxTailnet(dir, name)
	if err != nil {
		return network{}, err
	}

	n, err := selectNetwork(cmd, f, provider.Network{Domain: domain, ID: id}, "")
	if err != nil && domain != "" {
		return network{}, withHint(err, fmt.Sprintf("If the box was replaced on another tailnet, run 'codebox up %s' to refresh its SSH pin.", name))
	}

	return n, err
}

func selectNetwork(cmd *cobra.Command, f *config.File, recorded provider.Network, preferred string) (network, error) {
	name := preferred
	if recorded.Domain != "" {
		name = f.TailnetForDomain(recorded.Domain)
		if name == "" && (len(f.Tailnets) != 0 || recorded.Name != "") {
			return network{}, fmt.Errorf("the box's tailnet %q is not configured; add it with 'codebox config tailnet add'", recorded.Domain)
		}
	}

	if cmd.Flags().Changed("tailnet") {
		requested := stringFlag(cmd, "tailnet")
		if f.Tailnets[requested] == nil {
			return network{}, fmt.Errorf("unknown tailnet %q; check 'codebox config list'", requested)
		}

		if recorded.Domain != "" && requested != name {
			return network{}, fmt.Errorf("box belongs to tailnet %q, not %q", name, requested)
		}

		name = requested
	}

	if name == "" && len(f.Tailnets) > 1 {
		return network{}, errors.New("select a tailnet with --tailnet <name>; see 'codebox config list'")
	}

	if name == "" && len(f.Tailnets) == 1 {
		name = f.TailnetDefault()
	}

	settings := f.Tailnets[name]

	key, err := provider.EnvName(cmp.Or(settings["auth-key"], config.DefaultAuthKey))
	if err != nil {
		return network{}, err
	}

	recorded.Name = name
	if name != "" {
		recorded.Domain = settings["domain"]
	}

	return network{Network: recorded, tag: configuredTag(settings["tag"]), keyEnv: key}, nil
}

func matchesNetwork(n provider.Network, st *tailnet.Status) bool {
	// Older Tailscale clients report a domain but no stable ID.
	return (n.Domain == "" || n.Domain == st.Domain) && (n.ID == "" || st.StableID == "" || n.ID == st.StableID)
}

// Bind an implicit selection to the first observation too: a switch during
// setup or an SSH wait must not redirect the next poll to a namesake.
func (n *network) check(st *tailnet.Status) error {
	if !matchesNetwork(n.Network, st) {
		return explain(errWrongTailnet, fmt.Sprintf("This box requires tailnet %q.", cmp.Or(n.Name, n.Domain)),
			"Check 'tailscale switch --list', then run 'tailscale switch <account>' and retry.")
	}

	n.Domain, n.ID = st.Domain, cmp.Or(st.StableID, n.ID)
	if !n.Valid() {
		return explain(errWrongTailnet, "Cannot verify the active Tailscale network.", "Check 'tailscale status'.")
	}

	return nil
}
