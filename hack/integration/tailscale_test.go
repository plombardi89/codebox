package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// This client belongs only to the opt-in live tests. The API's device ID
// addresses DELETE; its stable node ID is what codebox pins for SSH.
type tailscaleAPI struct{ base, key string }

type device struct {
	ID       string   `json:"id"`
	NodeID   string   `json:"nodeId"`
	Hostname string   `json:"hostname"`
	Tags     []string `json:"tags"`
}

func (api tailscaleAPI) request(ctx context.Context, method, path string, result any) error {
	client := http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	req, err := http.NewRequestWithContext(ctx, method, api.base+path, http.NoBody)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bearer "+api.key)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}

	defer resp.Body.Close()

	if method == http.MethodDelete && resp.StatusCode == http.StatusNotFound {
		return nil // Already removed; the final list checks this too.
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Tailscale %s: HTTP %d", method, resp.StatusCode)
	}

	if result != nil {
		return json.NewDecoder(resp.Body).Decode(result)
	}

	return nil
}

func (api tailscaleAPI) devices(ctx context.Context) ([]device, error) {
	var list struct{ Devices []device }
	if err := api.request(ctx, http.MethodGet, "/tailnet/-/devices?fields=all", &list); err != nil {
		return nil, err
	}

	if list.Devices == nil {
		return nil, errors.New("Tailscale returned no device list")
	}

	return list.Devices, nil
}

func (api tailscaleAPI) checkUnused(ctx context.Context, name string) error {
	devices, err := api.devices(ctx)
	if err != nil {
		return fmt.Errorf("checking Tailscale access before creation: %w", err)
	}

	for _, d := range devices {
		if strings.EqualFold(d.Hostname, boxname.Hostname(name)) {
			return fmt.Errorf("Tailscale already has a machine for %s", name)
		}
	}

	return nil
}

// A matching hostname alone is never enough, even for a random test name.
// Include expired devices: logging out a container leaves its record behind.
func (api tailscaleAPI) cleanup(ctx context.Context, name string, pins ...string) error {
	devices, err := api.devices(ctx)
	if err != nil {
		return err
	}

	var errs []error

	removed := make(map[string]bool)

	for _, d := range devices {
		if d.Hostname != boxname.Hostname(name) {
			continue
		}

		_, idErr := strconv.ParseUint(d.ID, 10, 64)
		if idErr != nil || d.NodeID == "" || !slices.Contains(d.Tags, tailnet.Tag()) ||
			!slices.Contains(pins, sshconfig.NodeAlias(name, d.NodeID)) {
			errs = append(errs, errors.New("left an unverified machine untouched"))

			continue
		}

		if err := api.request(ctx, http.MethodDelete, "/device/"+d.ID, nil); err != nil {
			errs = append(errs, err)
		} else {
			removed[d.NodeID] = true
		}
	}

	// A key for a different tailnet can return a valid but unrelated list.
	if len(removed) == 0 {
		if len(errs) == 0 && slices.ContainsFunc(pins, func(pin string) bool { return pin != "" }) {
			return errors.New("no pinned machines visible; check the API key's tailnet")
		}

		return errors.Join(errs...)
	}

	remaining, err := api.devices(ctx)
	if err != nil {
		errs = append(errs, err)
	}

	for _, d := range remaining {
		if removed[d.NodeID] {
			errs = append(errs, errors.New("deleted machine is still listed"))
		}
	}

	return errors.Join(errs...)
}
