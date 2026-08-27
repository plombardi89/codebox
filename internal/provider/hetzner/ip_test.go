package hetzner

import (
	"net"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
)

// TestPublicIPv4 covers a corruption bug: net.IP is a slice, so calling
// String() on an absent address returns the literal text "<nil>". That value
// was persisted to state.json, written into the generated SSH config, and
// handed to the readiness probe, producing baffling connection failures.
func TestPublicIPv4(t *testing.T) {
	t.Parallel()

	withIP := &hcloud.Server{}
	withIP.PublicNet.IPv4.IP = net.ParseIP("192.0.2.10")

	withoutIP := &hcloud.Server{}

	tests := []struct {
		name   string
		server *hcloud.Server
		want   string
	}{
		{name: "server with IPv4", server: withIP, want: "192.0.2.10"},
		{name: "IPv6-only server has no IPv4", server: withoutIP, want: ""},
		{name: "nil server", server: nil, want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := publicIPv4(tt.server)

			if got != tt.want {
				t.Errorf("publicIPv4() = %q, want %q", got, tt.want)
			}

			if got == "<nil>" {
				t.Error(`publicIPv4() returned the literal string "<nil>"`)
			}
		})
	}
}
