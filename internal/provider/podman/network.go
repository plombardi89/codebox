package podman

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/plombardi89/codebox/internal/provider"
)

// The podman network every box runs on, which keeps it off the networks
// around the machine it runs on.
//
// A rootless container's connections leave through the host's own sockets,
// so without it a box reaches whatever the host reaches: the host's own
// services, its LAN and router, and, on a host that is on the tailnet, every
// machine there, with the host's tailnet identity rather than the box's, so
// that no tailnet policy for the box applies. The network routes every
// private, shared and link-local range to an address in its subnet that
// nothing holds, and has no IPv6, so the box reaches the internet alone, as
// a cloud VM does. Tailscale on the box joins the tailnet over the internet,
// and is reached through it.
//
// The box cannot change its routes: a rootless container has no
// CAP_NET_ADMIN, not even for root, whom dev can become.
const (
	networkName    = "codebox"
	networkSubnet  = "10.89.250.0/24"
	networkIPRange = "10.89.250.0/25"

	// nowhere is the address the network routes what it blocks to: in its
	// subnet, outside the range containers are given addresses from, so
	// that nothing ever holds it and a connection there fails.
	nowhere = "10.89.250.254"
)

// blockedRanges are the ranges a box cannot reach: private (RFC 1918),
// shared address space (RFC 6598), which the tailnet uses, and link-local,
// which podman maps to the host.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var blockedRanges = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"}

// boxNetwork is the network as codebox creates it.
func boxNetwork() network {
	routes := make([]route, len(blockedRanges))
	for i, r := range blockedRanges {
		routes[i] = route{destination: r, gateway: nowhere}
	}

	return network{
		name: networkName, labels: map[string]string{provider.LabelManaged: "true"},
		subnet: networkSubnet, ipRange: networkIPRange, routes: routes,
	}
}

// errUnsafeNetwork reports a podman network of the boxes' network's name
// that would not keep a box off the machine's networks.
var errUnsafeNetwork = errors.New("the podman network for boxes does not keep them off this machine's networks")

// checkNetwork refuses n, the podman network of the boxes' network's name, if
// it is not codebox's, or no longer blocks every range codebox's does.
func checkNetwork(n *network) error {
	want := boxNetwork()

	var problem string

	switch {
	case n.labels[provider.LabelManaged] != "true":
		problem = "was not created by codebox"
	case n.ipv6:
		problem = "has IPv6, which it does not block"
	case n.subnet != want.subnet:
		problem = fmt.Sprintf("has the subnet %s, not %s", n.subnet, want.subnet)
	default:
		for _, r := range want.routes {
			if !slices.Contains(n.routes, r) {
				problem = fmt.Sprintf("does not route %s to %s", r.destination, r.gateway)

				break
			}
		}
	}

	if problem == "" {
		return nil
	}

	return fmt.Errorf("podman network %q %s: %w; remove it with 'podman network rm %s' once no "+
		"container uses it, and codebox creates it again", n.name, problem, errUnsafeNetwork, n.name)
}

// lookUpNetwork returns the boxes' network, nil if there is none yet, or an
// error if it would not keep a box off the machine's networks.
func (p *podmanProvider) lookUpNetwork(ctx context.Context) (*network, error) {
	n, err := p.engine.network(ctx, networkName)
	if err != nil {
		return nil, fmt.Errorf("looking up podman network %s: %w", networkName, err)
	}

	if n == nil {
		return nil, nil
	}

	return n, checkNetwork(n)
}

// ensureNetwork makes sure the boxes' network exists, and keeps a box off
// the machine's networks, creating it if it does not exist.
func (p *podmanProvider) ensureNetwork(ctx context.Context) error {
	n, err := p.lookUpNetwork(ctx)
	if err != nil || n != nil {
		return err
	}

	p.log.Info("creating the podman network boxes run on", "network", networkName, "subnet", networkSubnet)

	if err := p.engine.createNetwork(ctx, boxNetwork()); err != nil {
		return fmt.Errorf("creating podman network %s: %w", networkName, err)
	}

	return nil
}
