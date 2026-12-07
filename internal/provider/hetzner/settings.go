package hetzner

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// settingsFor resolves what to create a box's server with.
//
// A server rebuilt -- by --recreate, or after it was deleted out of band --
// keeps the type and location it was created with unless others are given
// explicitly, so a box created with --hetzner-location fsn1 is not moved to
// the default location. The image follows the flags, so a rebuild picks up a
// newer default.
func settingsFor(cfg *Config, st *state.Box) (serverType, location, image string) {
	serverType, location, image = cfg.ServerType, cfg.Location, cfg.Image

	if rec := st.ProviderData[KeyServerType]; rec != "" && !cfg.ServerTypeSet {
		serverType = rec
	}

	if rec := st.ProviderData[KeyLocation]; rec != "" && !cfg.LocationSet {
		location = rec
	}

	return serverType, location, image
}

// serverSettings are what a box's server is created with, as the API knows
// them.
type serverSettings struct {
	serverType *hcloud.ServerType
	location   *hcloud.Location
	image      *hcloud.Image
}

// resolveSettings works out what to create the box's server with, and checks
// that Hetzner has each of them: a server type, available in a location, and
// an image built for the server type's architecture.
//
// Both CheckRebuild and the create itself use it, so the create refuses what
// CheckRebuild does, before it creates anything, and CheckRebuild refuses it
// before 'up --recreate' destroys the VM it would replace. Without it, an
// empty --hetzner-server-type was refused only by the create, with no VM
// left.
func resolveSettings(ctx context.Context, client *hcloud.Client, req provider.Request) (serverSettings, error) {
	var s serverSettings

	cfg, ok := req.Config.(*Config)
	if !ok {
		return s, fmt.Errorf("hetzner: unexpected config type %T", req.Config)
	}

	serverType, location, image := settingsFor(cfg, req.Box)

	for _, f := range []struct{ flag, value string }{
		{"--hetzner-server-type", serverType}, {"--hetzner-location", location}, {"--hetzner-image", image},
	} {
		if f.value == "" {
			return s, fmt.Errorf("%s must not be empty", f.flag)
		}
	}

	var err error

	if s.serverType, _, err = client.ServerType.GetByName(ctx, serverType); err != nil {
		return s, fmt.Errorf("looking up server type %q: %w", serverType, err)
	} else if s.serverType == nil {
		return s, fmt.Errorf("server type %q does not exist at Hetzner (--hetzner-server-type)", serverType)
	}

	if s.location, _, err = client.Location.GetByName(ctx, location); err != nil {
		return s, fmt.Errorf("looking up location %q: %w", location, err)
	} else if s.location == nil {
		return s, fmt.Errorf("location %q does not exist at Hetzner (--hetzner-location)", location)
	}

	// A server type lists where it can be had; one that lists nowhere is
	// left for the create to judge.
	if l := s.serverType.Locations; len(l) > 0 && !slices.ContainsFunc(l, func(l hcloud.ServerTypeLocation) bool {
		return l.Location != nil && l.Location.Name == location
	}) {
		return s, fmt.Errorf("server type %q is not available in %s; choose another with --hetzner-server-type "+
			"or --hetzner-location", serverType, location)
	}

	arch := s.serverType.Architecture

	if s.image, _, err = client.Image.GetByNameAndArchitecture(ctx, image, arch); err != nil {
		return s, fmt.Errorf("looking up image %q: %w", image, err)
	} else if s.image == nil {
		return s, fmt.Errorf("image %q does not exist at Hetzner for %s servers (--hetzner-image)", image, arch)
	}

	return s, nil
}

// CheckRebuild implements provider.Provider. It refuses what the create
// would -- settings Hetzner does not have, another box's server or firewall
// of the box's name, a shared firewall -- reading what it needs from the
// API, and changing nothing there or in req.Box.
func (h *hetznerProvider) CheckRebuild(ctx context.Context, req provider.Request) error {
	client, err := h.newClient()
	if err != nil {
		return fmt.Errorf("creating hcloud client: %w", err)
	}

	if _, err := resolveSettings(ctx, client, req); err != nil {
		return err
	}

	box := *req.Box
	box.ProviderData = maps.Clone(req.Box.ProviderData)
	req.Box = &box

	res, err := h.resolve(ctx, client, req)
	if errors.Is(err, provider.ErrNothingFound) {
		// The box is created afresh, as Up creates it.
		for _, k := range resourceKeys {
			delete(box.ProviderData, k)
		}

		res, err = h.resolve(ctx, client, req)
	}

	if err != nil {
		return err
	}

	return checkCreate(&box, res)
}
