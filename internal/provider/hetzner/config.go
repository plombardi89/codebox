package hetzner

import (
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
)

// Defaults for the flags this provider registers.
const (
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
func (h *hetznerProvider) ParseConfig(fs *pflag.FlagSet) (provider.Config, error) {
	cfg := &Config{}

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

		*f.dest = v
	}

	cfg.ServerTypeSet = fs.Changed("hetzner-server-type")
	cfg.LocationSet = fs.Changed("hetzner-location")
	cfg.ImageSet = fs.Changed("hetzner-image")

	return cfg, nil
}

// clientFromEnv creates a new hcloud client from the HCLOUD_TOKEN environment
// variable. It returns an error if the token is not set.
func clientFromEnv() (*hcloud.Client, error) {
	token := os.Getenv("HCLOUD_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("%s is %w.\n\n  Set HCLOUD_TOKEN to your Hetzner Cloud API token", Name, provider.ErrNotConfigured)
	}

	return hcloud.NewClient(
		hcloud.WithToken(token),
		hcloud.WithHTTPClient(&http.Client{Timeout: httpTimeout}),
	), nil
}
