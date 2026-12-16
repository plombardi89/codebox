package podman

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// A box's podman network, which keeps it off the networks around the
// machine it runs on, and off every other box's.
//
// A rootless container's connections leave through the host's own sockets,
// so without it a box reaches whatever the host reaches: the host's own
// services, its LAN and router, and, on a host that is on the tailnet, every
// machine there, with the host's tailnet identity rather than the box's, so
// that no tailnet policy for the box applies. Every box has a network of its
// own, whose routes send every private, shared and link-local range to an
// address in its subnet that nothing holds, and which has no IPv6: a box
// reaches the internet alone, as a cloud VM does. Two boxes on one network
// would reach each other, whatever its routes say, over the subnet they
// share. Tailscale on a box joins the tailnet over the internet, and is
// reached through it.
//
// The box cannot change its routes: a rootless container has no
// CAP_NET_ADMIN, not even for root, whom dev can become, and a box's is
// created without it, whatever containers.conf adds.
//
// A box's network has a /24 of networkPool of its own, the first no podman
// network has. Containers are given addresses from its lower half alone,
// and what it blocks is routed to its .254, which nothing ever holds.

// networkPool is where boxes' subnets are taken from.
var networkPool = netip.MustParsePrefix("10.89.128.0/17")

// blockedRanges are the ranges a box cannot reach: private (RFC 1918),
// shared address space (RFC 6598), which the tailnet uses, and link-local,
// which podman maps to the host.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var blockedRanges = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"}

// kindNetwork labels a box's network.
const kindNetwork = "network"

// droppedCaps are the capabilities a box's container is created without,
// whatever containers.conf adds: with either, root on the box could change
// its routes, or send what they would not.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var droppedCaps = []string{"NET_ADMIN", "NET_RAW"}

// subnetAddr returns the address at offset in subnet, a /24.
func subnetAddr(subnet netip.Prefix, offset byte) netip.Addr {
	a := subnet.Addr().As4()
	a[3] = offset

	return netip.AddrFrom4(a)
}

// boxNetwork is the network codebox creates for a box, named name, in
// subnet, a /24, labeled labels.
func boxNetwork(name string, subnet netip.Prefix, labels map[string]string) network {
	nowhere := subnetAddr(subnet, 254).String()

	routes := make([]route, len(blockedRanges))
	for i, r := range blockedRanges {
		routes[i] = route{destination: r, gateway: nowhere}
	}

	return network{
		name: name, labels: withKind(labels, kindNetwork), driver: "bridge",
		subnet:  subnet.String(),
		gateway: subnetAddr(subnet, 1).String(),
		ipRange: netip.PrefixFrom(subnet.Addr(), 25).String(),
		routes:  routes,
	}
}

// errUnsafeNetwork reports a box's network that would not keep it off the
// networks around it, and off other boxes.
var errUnsafeNetwork = errors.New("the box's podman network does not keep it off the networks around it")

// checkNetwork refuses n, a box's network, unless it is as codebox creates
// one, so that it keeps the box off every network around it: a bridge with
// a /24 of networkPool, which nothing else shares, its gateway at .1,
// addresses given from below .254, every blocked range routed to .254 and
// nothing routed anywhere else, and no IPv6. Its labels are checked as the
// box's resource's are, by the caller.
func checkNetwork(n *network) error {
	problem := networkProblem(n)
	if problem == "" {
		return nil
	}

	return fmt.Errorf("podman network %q %s: %w; remove it with 'podman network rm %s' once no "+
		"container uses it, and 'codebox up' creates it again", n.name, problem, errUnsafeNetwork, n.name)
}

func networkProblem(n *network) string {
	subnet, err := netip.ParsePrefix(n.subnet)
	if err != nil || subnet.Bits() != 24 || !networkPool.Contains(subnet.Addr()) || subnet.Masked() != subnet {
		return fmt.Sprintf("has the subnet %q, not a /24 of %s", n.subnet, networkPool)
	}

	want := boxNetwork(n.name, subnet, nil)

	switch {
	case n.driver != want.driver:
		return fmt.Sprintf("is a %q network, not a bridge", n.driver)
	case n.ipv6:
		return "has IPv6, which it does not block"
	case n.gateway != want.gateway:
		return fmt.Sprintf("has the gateway %q, not %s", n.gateway, want.gateway)
	}

	nowhere := subnetAddr(subnet, 254)

	start, startErr := netip.ParseAddr(n.leaseStart)
	end, endErr := netip.ParseAddr(n.leaseEnd)

	if startErr != nil || endErr != nil || !subnet.Contains(start) || !subnet.Contains(end) || !end.Less(nowhere) {
		return fmt.Sprintf("gives containers addresses from %q to %q, which reaches %s, where it sends what it blocks",
			n.leaseStart, n.leaseEnd, nowhere)
	}

	sorted := func(rs []route) []route {
		return slices.SortedFunc(slices.Values(rs), func(a, b route) int {
			return strings.Compare(a.destination+" "+a.gateway, b.destination+" "+b.gateway)
		})
	}

	if !slices.Equal(sorted(n.routes), sorted(want.routes)) {
		return fmt.Sprintf("has the routes %v, not %v alone", n.routes, want.routes)
	}

	return ""
}

// errUnsafeContainer reports a box's container that is not kept off the
// networks around it.
var errUnsafeContainer = errors.New("the box's container is not kept off the networks around it")

// checkContainer refuses c, a box's container, unless it is on the box's
// network alone, named network, and has neither capability with which root
// on the box could change its routes, or send what they would not. It is
// checked before the container is started, or given the key.
func checkContainer(c *container, network string) error {
	var problem string

	switch {
	case !slices.Equal(c.networks, []string{network}):
		problem = fmt.Sprintf("is on the networks %v, not on %s alone", c.networks, network)
	default:
		for _, capability := range droppedCaps {
			if slices.Contains(c.caps, "CAP_"+capability) {
				problem = "has CAP_" + capability

				break
			}
		}
	}

	if problem == "" {
		return nil
	}

	return fmt.Errorf("container %s %s: %w; 'codebox up --recreate' makes it again as it should be",
		c.name, problem, errUnsafeContainer)
}

// errNoSubnet reports that no subnet is left in networkPool for a box.
var errNoSubnet = errors.New("no /24 of " + networkPool.String() + " is free for a box's network")

// freeSubnet returns the first /24 of networkPool no podman network has.
func (p *podmanProvider) freeSubnet(ctx context.Context) (netip.Prefix, error) {
	all, err := p.engine.networks(ctx)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("listing podman networks: %w", err)
	}

	used := map[netip.Prefix]bool{}

	for _, n := range all {
		if prefix, err := netip.ParsePrefix(n.subnet); err == nil {
			used[prefix.Masked()] = true
		}
	}

	for subnet := netip.PrefixFrom(networkPool.Addr(), 24); networkPool.Contains(subnet.Addr()); {
		overlaps := false

		for u := range maps.Keys(used) {
			if u.Overlaps(subnet) {
				overlaps = true

				break
			}
		}

		if !overlaps {
			return subnet, nil
		}

		next := subnet.Addr().As4()
		if next[2] == 255 {
			break
		}

		next[2]++
		subnet = netip.PrefixFrom(netip.AddrFrom4(next), 24)
	}

	return netip.Prefix{}, errNoSubnet
}

// createNetwork creates the box's network, named name, labeled labels, in
// the first free subnet. Another box's create may take that subnet first;
// the next free one is tried then.
func (p *podmanProvider) createNetwork(ctx context.Context, name string, labels map[string]string) error {
	var lastErr error

	for range 3 {
		subnet, err := p.freeSubnet(ctx)
		if err != nil {
			return err
		}

		p.log.Debug("creating the box's podman network", "network", name, "subnet", subnet)

		if lastErr = p.engine.createNetwork(ctx, boxNetwork(name, subnet, labels)); lastErr == nil {
			return nil
		}
	}

	return fmt.Errorf("creating podman network %s: %w", name, lastErr)
}
