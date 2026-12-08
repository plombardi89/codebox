package podman

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
)

// TestCreate_RunsTheBoxOnTheBoxesNetwork: a box's container is on the network
// that keeps it off the machine's networks, created as the first box is, and
// used as it is by every box after it.
func TestCreate_RunsTheBoxOnTheBoxesNetwork(t *testing.T) {
	req := newRequest(t)
	p, e := created(t, req)

	if got := e.uses[req.Box.VMID].network; got != networkName {
		t.Errorf("container created on network %q, want %q", got, networkName)
	}

	want := boxNetwork()
	if got := e.networks[networkName]; got == nil || got.subnet != want.subnet || got.ipRange != want.ipRange ||
		!slices.Equal(got.routes, want.routes) || got.labels[provider.LabelManaged] != "true" {
		t.Errorf("network = %+v, want %+v", got, want)
	}

	e.fail["createNetwork"] = errFake

	other := newRequest(t)
	other.Box.Name = "other"

	if err := p.Up(t.Context(), other); err != nil {
		t.Errorf("creating a second box: %v; want the network as it is", err)
	}
}

// TestCreate_RefusesAnUnsafeNetwork: a network of the boxes' network's name
// that would not keep a box off the machine's networks -- not codebox's, or
// changed since -- is refused, before anything is made, by a create as by
// CheckRebuild, and named, with how to have codebox make it again.
func TestCreate_RefusesAnUnsafeNetwork(t *testing.T) {
	for name, change := range map[string]func(n *network){
		"not codebox's":      func(n *network) { n.labels = nil },
		"with IPv6":          func(n *network) { n.ipv6 = true },
		"another subnet":     func(n *network) { n.subnet = "10.89.1.0/24" },
		"a range not routed": func(n *network) { n.routes = n.routes[1:] },
		"a range routed out": func(n *network) { n.routes[0].gateway = "10.89.250.1" },
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()

			n := boxNetwork()
			change(&n)
			e.networks[networkName] = &n

			req := newRequest(t)

			for op, err := range map[string]error{
				"CheckRebuild": p.CheckRebuild(t.Context(), req),
				"creating Up":  p.Up(t.Context(), req),
			} {
				if !errors.Is(err, errUnsafeNetwork) {
					t.Errorf("%s = %v, want errUnsafeNetwork", op, err)
				}
			}

			if e.writeCount() != 0 || len(e.builds) != 0 {
				t.Errorf("%d changes and %d builds, want none", e.writeCount(), len(e.builds))
			}
		})
	}
}

// TestBoxNetwork_NowhereIsNeverAContainersAddress: what the network blocks is
// routed to an address in its subnet that no container is ever given, so
// that a connection there fails rather than reaching a box.
func TestBoxNetwork_NowhereIsNeverAContainersAddress(t *testing.T) {
	n := boxNetwork()
	addr := netip.MustParseAddr(nowhere)

	if !netip.MustParsePrefix(n.subnet).Contains(addr) || netip.MustParsePrefix(n.ipRange).Contains(addr) {
		t.Errorf("%s is not in %s, outside %s", nowhere, n.subnet, n.ipRange)
	}

	for _, r := range n.routes {
		if r.gateway != nowhere {
			t.Errorf("route %+v leads somewhere", r)
		}
	}

	// The tailnet's range, the Windows host behind WSL, a home LAN, and the
	// address podman maps to the host.
	for _, ip := range []string{"100.92.3.93", "172.22.128.1", "192.168.0.222", "169.254.1.2", "10.255.255.254"} {
		if !slices.ContainsFunc(n.routes, func(r route) bool {
			return netip.MustParsePrefix(r.destination).Contains(netip.MustParseAddr(ip))
		}) {
			t.Errorf("%s is not blocked", ip)
		}
	}
}
