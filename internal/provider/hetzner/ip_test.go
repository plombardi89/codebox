package hetzner

import (
	"net"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
)

// TestPublicIPv4 guards against net.IP rendering an absent address as the
// literal text "<nil>", which would then be recorded as the box's address.
func TestPublicIPv4(t *testing.T) {
	t.Parallel()

	server := &hcloud.Server{}
	if got := publicIPv4(server); got != "" {
		t.Errorf("publicIPv4 of an IPv6-only server = %q, want empty", got)
	}

	server.PublicNet.IPv4.IP = net.ParseIP("192.0.2.10")
	if got := publicIPv4(server); got != "192.0.2.10" {
		t.Errorf("publicIPv4 = %q, want 192.0.2.10", got)
	}
}
