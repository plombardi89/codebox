package hetzner

import (
	"cmp"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
)

// Defaults for the flags this provider registers.
const (
	DefaultTokenEnv   = "HCLOUD_TOKEN"
	DefaultServerType = "cx33"
	DefaultLocation   = "hel1"
	DefaultImage      = "fedora-45"
)

// httpTimeout bounds every Hetzner API call.
//
// hcloud.NewClient defaults to an http.Client with no timeout, so a hung
// connection would otherwise block the CLI indefinitely.
const httpTimeout = 60 * time.Second

// Config is the parsed Hetzner-specific configuration.
type Config struct {
	TokenEnv   string
	Token      provider.Secret `json:"-" yaml:"-"`
	ServerType string
	Location   string
	Image      string

	// ServerTypeSet, LocationSet and ImageSet record whether the values were
	// given explicitly, rather than being defaults: an explicit server type
	// or location replaces the one a box was created with when its server
	// is rebuilt, and none may differ from the server's when it is started.
	ServerTypeSet bool
	LocationSet   bool
	ImageSet      bool
}

func (cfg *Config) AccountKey() provider.AccountKey {
	// Two environment variables can point at the same credential. If unset,
	// report the missing variables separately so the user can fix both.
	if cfg.Token.IsZero() {
		return provider.AccountKey{Kind: Name, ID: cfg.TokenEnv}
	}

	return provider.AccountKey{Kind: Name, Token: cfg.Token}
}

func (cfg *Config) CreationDetails(box *provider.Box) []provider.Detail {
	size, location, _ := settingsFor(cfg, box)

	return []provider.Detail{
		{Label: "Location", Value: location},
		{Label: "Size", Value: size},
	}
}

// Name implements provider.Provider.
func (h *hetznerProvider) Name() string { return Name }

// RegisterFlags implements provider.Provider.
func (h *hetznerProvider) RegisterFlags(fs *pflag.FlagSet) {
	fs.String("hetzner-server-type", DefaultServerType, "Hetzner server type")
	fs.String("hetzner-location", DefaultLocation, "Hetzner datacenter location")
	fs.String("hetzner-image", DefaultImage, "Hetzner OS image")
}

// ParseConfig implements provider.Provider.
func (h *hetznerProvider) ParseConfig(fs *pflag.FlagSet, defaults provider.Settings, secrets provider.Secrets) (provider.Config, error) {
	key, err := provider.EnvName(cmp.Or(defaults["token"], "env://"+DefaultTokenEnv))
	if err != nil {
		return nil, err
	}

	cfg := &Config{TokenEnv: key, Token: secrets.Lookup(key)}

	for _, f := range []struct {
		name string
		dest *string
	}{
		{"hetzner-server-type", &cfg.ServerType},
		{"hetzner-location", &cfg.Location},
		{"hetzner-image", &cfg.Image},
	} {
		v, err := fs.GetString(f.name)
		if err != nil {
			return nil, fmt.Errorf("reading --%s: %w", f.name, err)
		}

		if setting := defaults[strings.TrimPrefix(f.name, "hetzner-")]; setting != "" && !fs.Changed(f.name) {
			v = setting
		}

		*f.dest = v
	}

	cfg.ServerTypeSet = fs.Changed("hetzner-server-type")
	cfg.LocationSet = fs.Changed("hetzner-location")
	cfg.ImageSet = fs.Changed("hetzner-image")

	return cfg, nil
}

// Use the same credential for discovery and every subsequent operation.
func clientFromEnv(raw provider.Config) (*hcloud.Client, error) {
	cfg, ok := raw.(*Config)
	if !ok && raw != nil {
		return nil, fmt.Errorf("hetzner: unexpected config type %T", raw)
	}

	// Direct provider callers may pass nil or a config without ParseConfig.
	if cfg == nil || cfg.TokenEnv == "" {
		cfg = &Config{TokenEnv: DefaultTokenEnv, Token: provider.NewSecret(os.Getenv(DefaultTokenEnv))}
	}

	if cfg.Token.IsZero() {
		return nil, fmt.Errorf("%s is %w.\n\n  Set %s to your Hetzner Cloud API token", Name, provider.ErrNotConfigured, cfg.TokenEnv)
	}

	return hcloud.NewClient(
		hcloud.WithToken(cfg.Token.Reveal()),
		hcloud.WithHTTPClient(&http.Client{Timeout: httpTimeout}),
	), nil
}
