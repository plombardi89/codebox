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
	DefaultImage      = "fedora-43"
)

// httpTimeout bounds every Hetzner API call.
//
// hcloud.NewClient defaults to an http.Client with no timeout, so a hung
// connection previously blocked the CLI indefinitely.
const httpTimeout = 60 * time.Second

// Config is the parsed Hetzner-specific configuration.
type Config struct {
	ServerType string
	Location   string
	Image      string

	// ServerTypeSet and LocationSet record whether the values were given
	// explicitly, rather than being defaults: an explicit value replaces
	// the one a box was created with when its server is rebuilt.
	ServerTypeSet bool
	LocationSet   bool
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

	return cfg, nil
}

// configFrom extracts this provider's configuration from a request, falling
// back to defaults when a caller supplied none (for example Down, which needs
// no settings).
func configFrom(req provider.Request) (*Config, error) {
	if req.Config == nil {
		return &Config{
			ServerType: DefaultServerType,
			Location:   DefaultLocation,
			Image:      DefaultImage,
		}, nil
	}

	cfg, ok := req.Config.(*Config)
	if !ok {
		return nil, fmt.Errorf("hetzner: unexpected config type %T", req.Config)
	}

	return cfg, nil
}

// client returns the hcloud client used for every API call.
func (h *hetznerProvider) client() (*hcloud.Client, error) {
	if h.newClient != nil {
		return h.newClient()
	}

	return clientFromEnv()
}

// clientFromEnv creates a new hcloud client from the HCLOUD_TOKEN environment
// variable. It returns an error if the token is not set.
func clientFromEnv() (*hcloud.Client, error) {
	token := os.Getenv("HCLOUD_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("HCLOUD_TOKEN environment variable is not set")
	}

	return hcloud.NewClient(
		hcloud.WithToken(token),
		hcloud.WithHTTPClient(&http.Client{Timeout: httpTimeout}),
	), nil
}
