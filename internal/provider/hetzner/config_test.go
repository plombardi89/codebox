package hetzner

import (
	"testing"

	"github.com/spf13/pflag"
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
}
