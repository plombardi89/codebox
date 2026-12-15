package hetzner

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
)

func TestParseConfig_RecordsExplicitFlags(t *testing.T) {
	t.Parallel()

	p := &hetznerProvider{}
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	p.RegisterFlags(fs)

	if err := fs.Parse([]string{"--hetzner-location", "fsn1"}); err != nil {
		t.Fatalf("parsing flags: %v", err)
	}

	raw, err := p.ParseConfig(fs)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}

	cfg, ok := raw.(*Config)
	if !ok {
		t.Fatalf("ParseConfig returned %T", raw)
	}

	if !cfg.LocationSet || cfg.ServerTypeSet {
		t.Errorf("LocationSet=%v ServerTypeSet=%v, want true and false", cfg.LocationSet, cfg.ServerTypeSet)
	}

	if cfg.Location != "fsn1" || cfg.ServerType != DefaultServerType {
		t.Errorf("Location=%q ServerType=%q, want fsn1 and the default type", cfg.Location, cfg.ServerType)
	}

	// Fedora 43 is deprecated by Hetzner and can no longer be created from
	// 12 February 2027.
	if cfg.Image != "fedora-45" {
		t.Errorf("Image = %q, want fedora-45", cfg.Image)
	}
}

// TestNotConfiguredWithoutAToken: without HCLOUD_TOKEN, this machine has
// no project to look for boxes in, which is not a failed search; every
// operation says what is missing.
func TestNotConfiguredWithoutAToken(t *testing.T) {
	t.Setenv("HCLOUD_TOKEN", "")

	p := New(slog.New(slog.DiscardHandler))
	ctx := context.Background()

	if _, err := p.Find(ctx, nil, "mybox"); !errors.Is(err, provider.ErrNotConfigured) {
		t.Errorf("Find error = %v, want ErrNotConfigured", err)
	}

	if _, err := p.List(ctx, nil); !errors.Is(err, provider.ErrNotConfigured) {
		t.Errorf("List error = %v, want ErrNotConfigured", err)
	}

	err := p.Up(ctx, provider.Request{Box: &provider.Box{Name: "mybox"}})
	if !errors.Is(err, provider.ErrNotConfigured) || !strings.Contains(err.Error(), "HCLOUD_TOKEN") {
		t.Errorf("Up error = %v, want ErrNotConfigured, naming HCLOUD_TOKEN", err)
	}
}

// TestUsesGuestAgent: Hetzner resets a server's root password, for its web
// console, through the QEMU guest agent, which a box's VM therefore needs.
func TestUsesGuestAgent(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	if err := p.Up(t.Context(), createRequest("mybox")); err != nil {
		t.Fatal(err)
	}

	creates := api.requestsFor("POST /servers")
	if len(creates) != 1 || !strings.Contains(string(creates[0].Body), "qemu-guest-agent") {
		t.Error("the provider's VMs are not given the guest agent")
	}
}
