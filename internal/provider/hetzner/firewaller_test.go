package hetzner

import (
	"context"
	"slices"
	"testing"
)

func TestFirewaller_ReportsWhatChanged(t *testing.T) {
	t.Parallel()

	p, _ := newTestProvider(t)
	req := createRequest(t, "mybox")
	ctx := context.Background()

	if err := p.Up(ctx, req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	added, err := p.AllowSSH(ctx, req, "203.0.113.7")
	if err != nil || !added {
		t.Fatalf("first AllowSSH = (%v, %v), want added", added, err)
	}

	added, err = p.AllowSSH(ctx, req, "203.0.113.7/32")
	if err != nil || added {
		t.Errorf("repeated AllowSSH = (%v, %v), want not added: the range was already allowed", added, err)
	}

	removed, err := p.RevokeSSH(ctx, req, "198.51.100.1")
	if err != nil || removed {
		t.Errorf("RevokeSSH of an absent range = (%v, %v), want not removed", removed, err)
	}

	removed, err = p.RevokeSSH(ctx, req, "203.0.113.7")
	if err != nil || !removed {
		t.Errorf("RevokeSSH = (%v, %v), want removed", removed, err)
	}
}

func TestRevokeAllSSH(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	ctx := context.Background()

	if err := p.Up(ctx, req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	for _, cidr := range []string{"203.0.113.0/24", "198.51.100.7/32"} {
		if _, err := p.AllowSSH(ctx, req, cidr); err != nil {
			t.Fatalf("AllowSSH(%s): %v", cidr, err)
		}
	}

	removed, err := p.RevokeAllSSH(ctx, req)
	if err != nil {
		t.Fatalf("RevokeAllSSH: %v", err)
	}

	slices.Sort(removed)

	if !slices.Equal(removed, []string{"198.51.100.7/32", "203.0.113.0/24"}) {
		t.Errorf("removed = %v, want both ranges", removed)
	}

	if fw, _ := api.firewallByName("codebox-mybox"); len(fw.Rules) != 0 {
		t.Errorf("firewall still has %d rules", len(fw.Rules))
	}

	removed, err = p.RevokeAllSSH(ctx, req)
	if err != nil || len(removed) != 0 {
		t.Errorf("second RevokeAllSSH = (%v, %v), want nothing removed", removed, err)
	}
}
