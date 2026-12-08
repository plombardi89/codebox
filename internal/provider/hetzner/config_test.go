package hetzner

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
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

func TestUp_RequiresAnHCLOUDToken(t *testing.T) {
	t.Setenv("HCLOUD_TOKEN", "")

	err := New(slog.New(slog.DiscardHandler)).Up(context.Background(), provider.Request{
		Box: &state.Box{Name: "mybox"}, KeyID: testBoxKeyID,
	})
	if err == nil || !strings.Contains(err.Error(), "HCLOUD_TOKEN") {
		t.Errorf("Up error = %v, want one naming HCLOUD_TOKEN", err)
	}
}

// TestUsesTailscaleSSH: a tailnet box is reached with Tailscale SSH.
func TestUsesTailscaleSSH(t *testing.T) {
	t.Parallel()

	if p, ok := New(slog.New(slog.DiscardHandler)).(provider.TailscaleSSH); !ok || !p.UsesTailscaleSSH() {
		t.Error("the provider's tailnet boxes are not reached with Tailscale SSH")
	}
}
