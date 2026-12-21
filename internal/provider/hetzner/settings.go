package hetzner

import (
	"context"
	"fmt"
	"slices"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"

	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/provider"
)

// The keys of Box.Resources that hold what the box's server was created
// with, as its resources' labels record it.
const (
	KeyServerType = "server_type"
	KeyLocation   = "location"
)

// settingLabels are the labels that record, on each of a box's resources,
// what its server was created with, by their keys in Box.Resources.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const maps.
var settingLabels = map[string]string{
	KeyServerType: "codebox-server-type",
	KeyLocation:   "codebox-location",
}

// settingsFor resolves what to create the server of box with.
//
// A server rebuilt -- by --recreate, after it was deleted out of band, or to
// finish a create cut short -- keeps the type and location the box was
// created with unless others are given explicitly, so a box created with
// --hetzner-location fsn1 is not moved to the default location. The image
// follows the flags, so a rebuild picks up a newer default.
func settingsFor(cfg *Config, box *provider.Box) (serverType, location, image string) {
	serverType, location, image = cfg.ServerType, cfg.Location, cfg.Image

	if rec := box.Resources[KeyServerType]; rec != "" && !cfg.ServerTypeSet {
		serverType = rec
	}

	if rec := box.Resources[KeyLocation]; rec != "" && !cfg.LocationSet {
		location = rec
	}

	return serverType, location, image
}

// boxLabels returns the labels each of the resources of box, whose server is
// created with serverType in location, carries.
func boxLabels(box *provider.Box, serverType, location string) map[string]string {
	return provider.Labels(box.Name, box.Profile, box.InstanceName(), map[string]string{
		settingLabels[KeyServerType]: serverType,
		settingLabels[KeyLocation]:   location,
	})
}

// serverSettings are what a box's server is created with, as the API knows
// them.
type serverSettings struct {
	serverType *hcloud.ServerType
	location   *hcloud.Location
	image      *hcloud.Image
	userData   provider.Secret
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

	// Hetzner resets the root password for its web console through the
	// QEMU guest agent, so the cloud-init document installs it.
	var err error
	if s.userData, err = cloudinit.ForVM(req, true); err != nil {
		return s, err
	}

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

	if s.serverType, _, err = client.ServerType.GetByName(ctx, serverType); err != nil {
		return s, fmt.Errorf("looking up server type %q: %w", serverType, err)
	} else if s.serverType == nil {
		return s, &provider.SizeUnavailableError{
			Size: serverType, Region: location, Reason: fmt.Sprintf("server type %q does not exist at Hetzner", serverType),
			Hint: "Choose another server type with --hetzner-server-type.",
		}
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
		return s, &provider.SizeUnavailableError{
			Size: serverType, Region: location, Reason: fmt.Sprintf("server type %q is not available in %s", serverType, location),
			Hint: "Choose another server type with --hetzner-server-type or another location with --hetzner-location.",
		}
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
// would -- settings Hetzner does not have, a resource of another's with a
// name the box's need, a firewall that is not as codebox made it -- reading
// what it needs from the API, and changing nothing there or in req.Box.
func (h *hetznerProvider) CheckRebuild(ctx context.Context, req provider.Request) error {
	client, err := h.newClient(req.Config)
	if err != nil {
		return err
	}

	if _, err := resolveSettings(ctx, client, req); err != nil {
		return err
	}

	res, err := captured(ctx, client, req.Box)
	if err != nil {
		return err
	}

	return checkCreate(ctx, client, req.Box, res)
}
