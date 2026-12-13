package podman

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
)

// TestCreate_GivesEachBoxANetworkOfItsOwn: a box's container is on a network
// of the box's own, created with it, in a /24 of the pool no other network
// has, which blocks every local range: two boxes share no subnet, and so
// cannot reach each other. The network is the box's, recorded, labeled and
// checked as its other resources are; a rebuild keeps it, and 'rm' removes
// it.
func TestCreate_GivesEachBoxANetworkOfItsOwn(t *testing.T) {
	p, e := newTestProvider()

	// The user's own network, in the pool.
	e.nets["mine"] = &network{name: "mine", subnet: "10.89.128.0/24"}

	first, second := newRequest(), newRequest()
	second.Box = &provider.Box{Name: "other", Provider: Name}

	for _, req := range []provider.Request{first, second} {
		if err := p.Up(t.Context(), req); err != nil {
			t.Fatalf("creating %s: %v", req.Box.Name, err)
		}
	}

	subnets := map[string]bool{}

	for _, req := range []provider.Request{first, second} {
		box := req.Box
		name := resourceNames(box.Name).network
		n := e.nets[name]

		if n == nil || box.Resources[KeyNetwork] != name || !ownedAs(n.labels, box.Name, kindNetwork) {
			t.Fatalf("%s: network %+v, recorded %q", box.Name, n, box.Resources[KeyNetwork])
		}

		if err := checkNetwork(n); err != nil {
			t.Errorf("%s: %v", box.Name, err)
		}

		if got := e.ctrs[box.VMID].networks; !slices.Equal(got, []string{name}) {
			t.Errorf("%s: container on %v, want %s alone", box.Name, got, name)
		}

		subnets[n.subnet] = true
	}

	if len(subnets) != 2 || subnets["10.89.128.0/24"] {
		t.Errorf("subnets %v, want two of the boxes' own, none the user's", subnets)
	}

	first = again(t, p, first)

	if err := p.DestroyVM(t.Context(), existing(first)); err != nil {
		t.Fatal(err)
	}

	if e.nets[resourceNames("mybox").network] == nil {
		t.Error("DestroyVM removed the box's network")
	}

	first = again(t, p, first)

	if err := p.Delete(t.Context(), existing(first)); err != nil {
		t.Fatal(err)
	}

	if e.nets[resourceNames("mybox").network] != nil || first.Box.Resources[KeyNetwork] != "" {
		t.Error("Delete left the box's network")
	}
}

// TestCreate_ASubnetTakenMeanwhile: another create may take the subnet a box
// was to have, as the box's network is created; the next free one is taken.
func TestCreate_ASubnetTakenMeanwhile(t *testing.T) {
	p, e := newTestProvider()

	e.onWrite = func() {
		e.mu.Lock()
		defer e.mu.Unlock()

		if e.nets["racer"] == nil {
			e.nets["racer"] = &network{name: "racer", subnet: "10.89.128.0/24"}
		}
	}

	req := newRequest()

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if got := e.nets[req.Box.Resources[KeyNetwork]].subnet; got != "10.89.129.0/24" {
		t.Errorf("subnet %s, want the next free one", got)
	}
}

func TestFreeSubnet_NoneLeft(t *testing.T) {
	p, e := newTestProvider()
	e.nets["all"] = &network{name: "all", subnet: networkPool.String()}

	if err := p.Up(t.Context(), newRequest()); !errors.Is(err, errNoSubnet) {
		t.Errorf("Up = %v, want errNoSubnet", err)
	}
}

// TestNetwork_ChangedIsRefused: a box's network that would no longer keep it
// off the networks around it -- however it was changed -- is refused before
// its container is started, and before a rebuild removes anything.
func TestNetwork_ChangedIsRefused(t *testing.T) {
	for name, change := range map[string]func(n *network){
		"with IPv6":                  func(n *network) { n.ipv6 = true },
		"not a bridge":               func(n *network) { n.driver = "macvlan" },
		"a subnet outside the pool":  func(n *network) { n.subnet = "10.89.1.0/24" },
		"a subnet not a /24":         func(n *network) { n.subnet = "10.89.128.0/23" },
		"another gateway":            func(n *network) { n.gateway = "10.89.128.254" },
		"addresses given up to .254": func(n *network) { n.leaseEnd = "10.89.128.254" },
		"a range not routed":         func(n *network) { n.routes = n.routes[1:] },
		"a range routed out":         func(n *network) { n.routes[0].gateway = "10.89.128.1" },
		"a route more":               func(n *network) { n.routes = append(n.routes, route{"192.168.0.0/24", "10.89.128.1"}) },
	} {
		t.Run(name, func(t *testing.T) {
			req := newRequest()
			p, e := created(t, req)
			req = again(t, p, req)

			if err := p.Down(t.Context(), existing(req)); err != nil {
				t.Fatal(err)
			}

			change(e.nets[req.Box.Resources[KeyNetwork]])

			writes := e.writeCount()

			for op, err := range map[string]error{
				"resuming Up":  p.Up(t.Context(), existing(req)),
				"CheckRebuild": p.CheckRebuild(t.Context(), req),
			} {
				if !errors.Is(err, errUnsafeNetwork) {
					t.Errorf("%s = %v, want errUnsafeNetwork", op, err)
				}
			}

			if e.writeCount() != writes || e.ctrs[req.Box.VMID].running() {
				t.Error("the box's container was started, or something changed")
			}

			// Nor is the box's container made again on it.
			if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
				t.Fatal(err)
			}

			if err := p.Up(t.Context(), again(t, p, req)); !errors.Is(err, errUnsafeNetwork) || len(e.ctrs) != 0 {
				t.Errorf("creating Up = %v, %d containers; want errUnsafeNetwork, and none made", err, len(e.ctrs))
			}
		})
	}
}

// TestContainer_KeptOffTheNetworks: a box's container is created without the
// capabilities that would let root on the box change its routes, whatever
// containers.conf adds, and one that is on another network too, or has
// them, is refused before it is started.
func TestContainer_KeptOffTheNetworks(t *testing.T) {
	p, e := newTestProvider()
	e.caps = append(e.caps, "CAP_NET_ADMIN", "CAP_NET_RAW")

	req := newRequest()

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("Up with podman adding CAP_NET_ADMIN: %v", err)
	}

	id := req.Box.VMID

	if spec := e.uses[id]; !slices.Equal(spec.capDrop, []string{"NET_ADMIN", "NET_RAW"}) {
		t.Errorf("container created dropping %v", spec.capDrop)
	}

	for name, change := range map[string]func(c *container){
		"another network too": func(c *container) { c.networks = append(c.networks, "podman") },
		"CAP_NET_ADMIN":       func(c *container) { c.caps = append(c.caps, "CAP_NET_ADMIN") },
	} {
		c := e.ctrs[id]
		before := *c

		change(c)
		c.status = "exited"

		if err := p.Up(t.Context(), existing(again(t, p, req))); !errors.Is(err, errUnsafeContainer) || c.running() {
			t.Errorf("%s: Up = %v, running %v; want it refused, not started", name, err, c.running())
		}

		*c = before
	}
}

// TestBoxNetwork_NowhereIsNeverAContainersAddress: what a box's network
// blocks is routed to an address in its subnet that no container is ever
// given, so that a connection there fails rather than reaching anything.
func TestBoxNetwork_NowhereIsNeverAContainersAddress(t *testing.T) {
	subnet := netip.MustParsePrefix("10.89.200.0/24")
	n := boxNetwork("codebox-x", subnet, map[string]string{})
	nowhere := netip.MustParseAddr("10.89.200.254")

	if !netip.MustParsePrefix(n.subnet).Contains(nowhere) || netip.MustParsePrefix(n.ipRange).Contains(nowhere) ||
		n.gateway == nowhere.String() {
		t.Errorf("%s is not in %s, outside %s and not its gateway %s", nowhere, n.subnet, n.ipRange, n.gateway)
	}

	for _, r := range n.routes {
		if r.gateway != nowhere.String() {
			t.Errorf("route %+v leads somewhere", r)
		}
	}

	// The tailnet's range, the Windows host behind WSL, a home LAN, the
	// address podman maps to the host, and WSL's DNS.
	for _, ip := range []string{"100.92.3.93", "172.22.128.1", "192.168.0.222", "169.254.1.2", "10.255.255.254"} {
		if !slices.ContainsFunc(n.routes, func(r route) bool {
			return netip.MustParsePrefix(r.destination).Contains(netip.MustParseAddr(ip))
		}) {
			t.Errorf("%s is not blocked", ip)
		}
	}
}
