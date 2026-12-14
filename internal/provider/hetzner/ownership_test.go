package hetzner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/hetznercloud/hcloud-go/v2/hcloud/schema"

	"github.com/plombardi89/codebox/internal/provider"
)

func TestBoxLabels_AreValidHetznerLabels(t *testing.T) {
	t.Parallel()

	box := &provider.Box{
		Name:    "a-55-character-box-name-is-the-longest-codebox-accepts",
		Profile: "a.profile_name-of-63-characters-which-is-what-a-label-can-hold9",
	}

	labels := map[string]any{}
	for k, v := range boxLabels(box, "cpx41", "nbg1") {
		labels[k] = v
	}

	if ok, err := hcloud.ValidateResourceLabels(labels); !ok {
		t.Errorf("labels rejected by Hetzner's rules: %v", err)
	}
}

// TestUp_GivesEachBoxAThrowawayKey: a box's server is created with an SSH
// key of its own, so that Hetzner sets no root password; nothing logs in
// with it, and its private half is not kept. Another box's key, or one
// uploaded by hand, is never used.
func TestUp_GivesEachBoxAThrowawayKey(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.addSSHKey("uploaded-by-hand", testPublicKey(t), nil)

	for _, name := range []string{"one", "two"} {
		if err := p.Up(context.Background(), createRequest(name)); err != nil {
			t.Fatalf("Up %s: %v", name, err)
		}
	}

	api.mu.Lock()
	defer api.mu.Unlock()

	keys := map[string]string{}

	for _, k := range api.sshKeys {
		keys[k.Name] = k.PublicKey

		if k.Name != "uploaded-by-hand" && !provider.OwnedBy(k.Labels, strings.TrimPrefix(k.Name, "codebox-")) {
			t.Errorf("SSH key %s is labeled %v", k.Name, k.Labels)
		}
	}

	if len(keys) != 3 || keys["codebox-one"] == "" || keys["codebox-one"] == keys["codebox-two"] {
		t.Errorf("SSH keys = %v, want one of each box's own, and the one uploaded by hand", keys)
	}
}

// TestUp_RefusesANameOfAnothersResource covers a server, SSH key or firewall
// that has a name the box's needs, but is not labeled as the box's: someone
// else's, or another codebox's box of the same name. It is not used, nor
// changed, and nothing is created.
func TestUp_RefusesANameOfAnothersResource(t *testing.T) {
	t.Parallel()

	for name, occupy := range map[string]func(*fakeAPI){
		"server":   func(api *fakeAPI) { api.addServer("mybox", "running", nil) },
		"SSH key":  func(api *fakeAPI) { api.addSSHKey("codebox-mybox", testPublicKey(t), map[string]string{"x": "y"}) },
		"firewall": func(api *fakeAPI) { api.addFirewall("codebox-mybox", ownLabels("other"), nil) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)
			occupy(api)

			if err := p.Up(context.Background(), createRequest("mybox")); !errors.Is(err, provider.ErrForeign) {
				t.Errorf("Up = %v, want ErrForeign", err)
			}

			if api.writeCount() != 0 {
				t.Error("the refused create changed something")
			}
		})
	}
}

// TestUp_RefusesAResourceOfTheBoxsMadeSinceItWasFound covers a box created
// on two machines at once: what the other made, which this one's Find did
// not find, is not taken over, and the create is refused.
func TestUp_RefusesAResourceOfTheBoxsMadeSinceItWasFound(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.addFirewall("codebox-mybox", ownLabels("mybox"), nil)

	if err := p.Up(context.Background(), createRequest("mybox")); !errors.Is(err, provider.ErrConflict) {
		t.Errorf("Up = %v, want ErrConflict", err)
	}

	if api.writeCount() != 0 {
		t.Error("the refused create changed something")
	}
}

// TestUp_RefusesAFirewallAttachedElsewhere: the box's firewall, which
// protects another server, is not the box's alone, and no server of the
// box's is created behind it.
func TestUp_RefusesAFirewallAttachedElsewhere(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	other := api.addServer("unrelated", "running", nil)
	fwID := api.addFirewall("codebox-mybox", ownLabels("mybox"), nil)
	api.attach(fwID, other)

	if err := p.Up(context.Background(), found(t, p, defaultConfig(), true)); !errors.Is(err, errFirewallChanged) {
		t.Fatalf("Up = %v, want errFirewallChanged", err)
	}

	if n := len(api.requestsFor("POST /servers")); n != 0 {
		t.Error("a server was created behind a firewall attached elsewhere")
	}
}

// TestUp_WarnsOfFirewallDrift covers a box whose server was given another
// firewall in the console, or lost its own: 'up' says so, and starts the box
// all the same, since it is the user's change to make.
func TestUp_WarnsOfFirewallDrift(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	var logs bytes.Buffer

	p.log = slog.New(slog.NewTextHandler(&logs, nil))

	if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
		t.Fatalf("Up: %v", err)
	}

	req := found(t, p, defaultConfig(), false)
	id, _ := capturedID(req.Box, KeyServerID)
	api.attach(api.addFirewall("ssh-from-anywhere", nil, nil), id)

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if !strings.Contains(logs.String(), "other firewalls than its own") {
		t.Errorf("Up did not warn of the other firewall:\n%s", logs.String())
	}
}

// TestDelete_LeavesAFirewallSharedWithAnotherServer ensures deleting a box
// never detaches its firewall from a server that is not the box's own.
func TestDelete_LeavesAFirewallSharedWithAnotherServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	other := api.addServer("unrelated", "running", nil)
	fwID := api.addFirewall("codebox-mybox", ownLabels("mybox"), nil)
	api.attach(fwID, other)

	if err := p.Delete(context.Background(), found(t, p, defaultConfig(), false)); err == nil {
		t.Fatal("Delete succeeded while the firewall protects another server")
	}

	fw, ok := api.firewall(fwID)
	if !ok || len(fw.AppliedTo) != 1 {
		t.Errorf("firewall present=%v applied_to=%v, want it left attached to the other server", ok, fw.AppliedTo)
	}
}

// TestDelete_DeletesAFirewallGivenRules: rules added to the box's firewall
// since codebox made it keep a server from being created behind it, but not
// the box from being deleted: the firewall goes with it.
func TestDelete_DeletesAFirewallGivenRules(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
		t.Fatalf("Up: %v", err)
	}

	req := found(t, p, defaultConfig(), false)
	id, _ := capturedID(req.Box, KeyFirewallID)

	api.mu.Lock()
	api.firewalls[id].Rules = []schema.FirewallRule{{
		Direction: "in", Protocol: "tcp", Port: hcloud.Ptr("22"),
		SourceIPs: []string{"0.0.0.0/0"},
	}}
	api.mu.Unlock()

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if api.serverCount() != 0 || api.sshKeyCount() != 0 || api.firewallCount() != 0 {
		t.Error("Delete left some of the box")
	}
}

// TestDelete_DeletesOnlyWhatIsLabeledAsTheBoxs covers a box whose create was
// cut short: what is labeled as the box's is deleted, and nothing else, an
// SSH key uploaded by hand above all.
func TestDelete_DeletesOnlyWhatIsLabeledAsTheBoxs(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	api.addSSHKey("uploaded-by-hand", testPublicKey(t), nil)
	api.addFirewall("codebox-mybox", ownLabels("mybox"), nil)

	if err := p.Delete(context.Background(), found(t, p, defaultConfig(), false)); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if api.sshKeyCount() != 1 || api.firewallCount() != 0 {
		t.Errorf("keys=%d firewalls=%d after Delete, want the key uploaded by hand kept and no firewall",
			api.sshKeyCount(), api.firewallCount())
	}
}

// TestFind_ReadsEveryPage covers a project with more resources than a page
// holds: Find and List read them all, so a box's second server, on a later
// page, makes it a conflict, and every box is listed.
func TestFind_ReadsEveryPage(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.pageSize = 1

	for i := range 5 {
		name := "box" + strconv.Itoa(i)
		api.addServer(name, "running", ownLabels(name))
	}

	api.addServer("box0-copy", "running", ownLabels("box0"))

	if _, err := p.Find(context.Background(), defaultConfig(), "box0"); !errors.Is(err, provider.ErrConflict) {
		t.Errorf("Find = %v, want ErrConflict for the second server on another page", err)
	}

	boxes, err := p.List(context.Background(), defaultConfig())
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(boxes) != 5 || boxes[0].Status != provider.StatusConflict || boxes[4].Name != "box4" {
		t.Errorf("List = %v, want box0, a conflict, to box4", boxes)
	}
}

// TestList_PassesOverWhatIsNotABox: List reports codebox's boxes, an
// earlier codebox's among them, and nothing that is not labeled as a box's.
func TestList_PassesOverWhatIsNotABox(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	api.addServer("mine", "off", ownLabels("mine"))
	api.addServer("old", "running", map[string]string{
		provider.LabelManaged: "true", provider.LabelBox: "old",
		"codebox-key": "0123456789abcdef",
	})
	api.addServer("unlabeled", "running", nil)
	api.addServer("bad-name", "running", map[string]string{provider.LabelManaged: "true", provider.LabelBox: "-x"})

	boxes, err := p.List(context.Background(), defaultConfig())
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(boxes) != 2 || boxes[0].Name != "mine" || boxes[0].Status != provider.StatusDown ||
		boxes[1].Name != "old" || boxes[1].Status != provider.StatusLegacy {
		t.Errorf("List = %v, want mine, down, and old, legacy", boxes)
	}
}

// TestOperations_RefuseAnyResourceNoLongerTheBoxs: each of the box's
// resources is checked, not only the first: one of them relabeled since the
// box was found refuses every operation, which changes nothing.
func TestOperations_RefuseAnyResourceNoLongerTheBoxs(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{"server", "SSH key", "firewall"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)

			if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
				t.Fatalf("Up: %v", err)
			}

			req := found(t, p, defaultConfig(), true)

			api.mu.Lock()

			switch kind {
			case "server":
				id, _ := capturedID(req.Box, KeyServerID)
				api.servers[id].Labels = ownLabels("other")
			case "SSH key":
				id, _ := capturedID(req.Box, KeySSHKeyID)
				api.sshKeys[id].Labels = ownLabels("other")
			case "firewall":
				id, _ := capturedID(req.Box, KeyFirewallID)
				api.firewalls[id].Labels = ownLabels("other")
			}

			api.mu.Unlock()

			writes := api.writeCount()

			for name, op := range map[string]func(provider.Request) error{
				"Up":           func(r provider.Request) error { return p.Up(context.Background(), r) },
				"Down":         func(r provider.Request) error { return p.Down(context.Background(), r) },
				"DestroyVM":    func(r provider.Request) error { return p.DestroyVM(context.Background(), r) },
				"Delete":       func(r provider.Request) error { return p.Delete(context.Background(), r) },
				"CheckRebuild": func(r provider.Request) error { return p.CheckRebuild(context.Background(), r) },
			} {
				if err := op(req); !errors.Is(err, provider.ErrNotOwned) {
					t.Errorf("%s = %v, want ErrNotOwned", name, err)
				}
			}

			if api.writeCount() != writes {
				t.Error("the refused operations changed something")
			}
		})
	}
}

// TestDelete_RechecksWhatItDeletesLast: the SSH key and firewall are deleted
// once the server is gone, which takes a while; each is read again first,
// and one relabeled meanwhile is left alone.
func TestDelete_RechecksWhatItDeletesLast(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{"SSH key", "firewall"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)

			if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
				t.Fatalf("Up: %v", err)
			}

			req := found(t, p, defaultConfig(), false)
			keyID, _ := capturedID(req.Box, KeySSHKeyID)
			fwID, _ := capturedID(req.Box, KeyFirewallID)

			api.hook("DELETE /servers/{id}", func(http.ResponseWriter, *http.Request) bool {
				api.mu.Lock()
				defer api.mu.Unlock()

				if kind == "SSH key" {
					api.sshKeys[keyID].Labels = ownLabels("other")
				} else {
					api.firewalls[fwID].Labels = ownLabels("other")
				}

				return false
			})

			if err := p.Delete(context.Background(), req); !errors.Is(err, provider.ErrNotOwned) {
				t.Errorf("Delete = %v, want ErrNotOwned", err)
			}

			if kind == "SSH key" && api.sshKeyCount() != 1 || kind == "firewall" && api.firewallCount() != 1 {
				t.Errorf("the %s relabeled meanwhile was deleted", kind)
			}
		})
	}
}

// TestDelete_RechecksTheFirewallOnceDetached: a firewall still attached to
// the box's deleted server is detached first, which takes a while too, and
// read again after: one relabeled meanwhile is left alone, and one still the
// box's deleted.
func TestDelete_RechecksTheFirewallOnceDetached(t *testing.T) {
	t.Parallel()

	for _, relabel := range []bool{false, true} {
		t.Run(fmt.Sprintf("relabeled=%v", relabel), func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)
			api.staleAttachments = true

			if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
				t.Fatalf("Up: %v", err)
			}

			req := found(t, p, defaultConfig(), false)
			fwID, _ := capturedID(req.Box, KeyFirewallID)

			var detaches int

			api.hook("POST /firewalls/{id}/actions/remove_from_resources", func(http.ResponseWriter, *http.Request) bool {
				api.mu.Lock()
				defer api.mu.Unlock()

				detaches++

				if relabel {
					api.firewalls[fwID].Labels = ownLabels("other")
				}

				return false
			})

			err := p.Delete(context.Background(), req)

			switch {
			case detaches != 1:
				t.Errorf("the firewall was detached %d times, want once", detaches)
			case relabel && (!errors.Is(err, provider.ErrNotOwned) || api.firewallCount() != 1):
				t.Errorf("Delete = %v, leaving %d firewalls; want ErrNotOwned, and the firewall kept", err,
					api.firewallCount())
			case !relabel && (err != nil || api.firewallCount() != 0):
				t.Errorf("Delete = %v, leaving %d firewalls; want the firewall deleted", err, api.firewallCount())
			}
		})
	}
}

// TestDestroyVM_RechecksWhatTheRebuildNeeds: what 'up --recreate' checks
// before it asks the user to confirm is checked again before the server is
// destroyed: a firewall given rules, or attached to another server,
// meanwhile, which the rebuild's create would refuse, leaves the server, and
// its disk, as they were.
func TestDestroyVM_RechecksWhatTheRebuildNeeds(t *testing.T) {
	t.Parallel()

	for _, change := range []string{"rules added", "attached to another server"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)

			if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
				t.Fatalf("Up: %v", err)
			}

			req := found(t, p, defaultConfig(), false)
			serverID, _ := capturedID(req.Box, KeyServerID)
			fwID, _ := capturedID(req.Box, KeyFirewallID)

			if err := p.CheckRebuild(context.Background(), req); err != nil {
				t.Fatalf("CheckRebuild: %v", err)
			}

			if change == "rules added" {
				api.mu.Lock()
				api.firewalls[fwID].Rules = []schema.FirewallRule{{
					Direction: "in", Protocol: "tcp", Port: hcloud.Ptr("22"), SourceIPs: []string{"0.0.0.0/0"},
				}}
				api.mu.Unlock()
			} else {
				api.attach(fwID, api.addServer("other", "running", nil))
			}

			writes := api.writeCount()

			if err := p.DestroyVM(context.Background(), req); err == nil {
				t.Error("DestroyVM succeeded, want it refused")
			}

			if api.writeCount() != writes {
				t.Error("the refused DestroyVM changed something")
			}

			if s := api.server(serverID); s.ID != serverID {
				t.Error("the box's server was deleted")
			}
		})
	}
}

// TestDown_RechecksTheServerBeforeCuttingItsPower: a server whose guest did
// not shut down in time has its power cut only if it is still the box's.
func TestDown_RechecksTheServerBeforeCuttingItsPower(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.shutdownPolls = -1
	p.timing.shutdownDeadline = 10 * time.Millisecond

	id := api.addServer("mybox", "running", ownLabels("mybox"))

	api.hook("POST /servers/{id}/actions/{action}", func(http.ResponseWriter, *http.Request) bool {
		api.mu.Lock()
		defer api.mu.Unlock()

		api.servers[id].Labels = ownLabels("other")

		return false
	})

	if err := p.Down(context.Background(), existingBox(id)); !errors.Is(err, provider.ErrNotOwned) {
		t.Errorf("Down = %v, want ErrNotOwned", err)
	}

	if got := api.serverActions(); !slices.Equal(got, []string{"shutdown"}) {
		t.Errorf("server actions = %v, want the shutdown alone", got)
	}
}

// TestUp_RefusesSettingsItWouldIgnore: starting a box's server takes no
// server type, location or image, so one given explicitly that is not the
// server's is refused, with how to rebuild the box with it -- whatever the
// labels say, which can be removed -- and one that is the server's is not.
// Defaults are not given explicitly, and so are not checked.
func TestUp_RefusesSettingsItWouldIgnore(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
		t.Fatalf("Up: %v", err)
	}

	// The labels that record the settings are gone: the server says them.
	api.mu.Lock()
	for _, srv := range api.servers {
		for _, label := range settingLabels {
			delete(srv.Labels, label)
		}
	}
	api.mu.Unlock()

	def := *defaultConfig()

	for name, tt := range map[string]struct {
		cfg     func(*Config)
		wantErr bool
	}{
		"another server type": {func(c *Config) { c.ServerType, c.ServerTypeSet = "cpx31", true }, true},
		"another location":    {func(c *Config) { c.Location, c.LocationSet = "fsn1", true }, true},
		"another image":       {func(c *Config) { c.Image, c.ImageSet = "ubuntu-24.04", true }, true},
		"the server's own":    {func(c *Config) { c.ServerTypeSet, c.LocationSet, c.ImageSet = true, true, true }, false},
		"others, as defaults": {func(c *Config) { c.ServerType, c.Location, c.Image = "cpx31", "fsn1", "ubuntu-24.04" }, false},
	} {
		cfg := def
		tt.cfg(&cfg)

		writes := api.writeCount()
		err := p.Up(context.Background(), found(t, p, &cfg, false))

		if tt.wantErr && (err == nil || !strings.Contains(err.Error(), "--recreate")) {
			t.Errorf("%s: Up = %v, want it refused, pointing at --recreate", name, err)
		}

		if tt.wantErr && api.writeCount() != writes {
			t.Errorf("%s: Up changed something", name)
		}

		if !tt.wantErr && err != nil {
			t.Errorf("%s: Up = %v", name, err)
		}
	}
}

// TestUp_RechecksTheServerOnceItSettles: a server that is changing when
// 'up' starts it is waited for, which takes a while, and is started only if
// it is then still the box's, and as the flags ask.
func TestUp_RechecksTheServerOnceItSettles(t *testing.T) {
	t.Parallel()

	for _, change := range []string{"relabeled", "rebuilt with another image"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)
			id := api.addServer("mybox", "rebuilding", ownLabels("mybox"))

			image := DefaultImage
			api.servers[id].Image = &schema.Image{Name: &image}

			var gets int

			api.hook("GET /servers/{id}", func(http.ResponseWriter, *http.Request) bool {
				api.mu.Lock()
				defer api.mu.Unlock()

				if gets++; gets == 2 {
					s := api.servers[id]
					s.Status = "off"

					if change == "relabeled" {
						s.Labels = ownLabels("other")
					} else {
						other := "ubuntu-24.04"
						s.Image = &schema.Image{Name: &other}
					}
				}

				return false
			})

			req := existingBox(id)
			cfg := *defaultConfig()
			cfg.ImageSet = true
			req.Config = &cfg

			err := p.Up(context.Background(), req)

			switch {
			case change == "relabeled" && !errors.Is(err, provider.ErrNotOwned):
				t.Errorf("Up = %v, want ErrNotOwned", err)
			case change != "relabeled" && (err == nil || !strings.Contains(err.Error(), "--recreate")):
				t.Errorf("Up = %v, want it refused, pointing at --recreate", err)
			}

			if got := api.serverActions(); len(got) != 0 {
				t.Errorf("server actions = %v, want none", got)
			}
		})
	}
}

// TestUp_WarnsOfFirewallsChangedAsTheServerIsCreated: a server the project
// gives another firewall as it is created -- by a label selector, say -- or
// whose firewall is given rules meanwhile, is warned of at once.
func TestUp_WarnsOfFirewallsChangedAsTheServerIsCreated(t *testing.T) {
	t.Parallel()

	for _, change := range []string{"another firewall", "rules added"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)

			var logs bytes.Buffer

			p.log = slog.New(slog.NewTextHandler(&logs, nil))

			selected := api.addFirewall("project-wide", nil, nil)

			// Hooks run before the request is routed, which sets its path
			// values.
			api.hook("GET /servers/{id}", func(_ http.ResponseWriter, r *http.Request) bool {
				id, err := strconv.ParseInt(path.Base(r.URL.Path), 10, 64)
				if err != nil {
					return false
				}

				if change == "another firewall" {
					api.attach(selected, id)

					return false
				}

				api.mu.Lock()
				defer api.mu.Unlock()

				for _, fw := range api.firewalls {
					if fw.Name == "codebox-mybox" {
						fw.Rules = []schema.FirewallRule{{
							Direction: "in", Protocol: "tcp", Port: hcloud.Ptr("22"), SourceIPs: []string{"0.0.0.0/0"},
						}}
					}
				}

				return false
			})

			if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
				t.Fatalf("Up: %v", err)
			}

			if !strings.Contains(logs.String(), "not as codebox made them") {
				t.Errorf("Up did not warn of the change:\n%s", logs.String())
			}
		})
	}
}

// TestRelabel_KeepsLabelsThatAreNotCodeboxs: a rebuild labels what survives
// of the box with what it is to be created with, and keeps the labels
// someone else gave it.
func TestRelabel_KeepsLabelsThatAreNotCodeboxs(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
		t.Fatalf("Up: %v", err)
	}

	req := found(t, p, defaultConfig(), false)
	fwID, _ := capturedID(req.Box, KeyFirewallID)

	api.mu.Lock()
	api.firewalls[fwID].Labels["team"] = "platform"
	api.mu.Unlock()

	req.Box.Profile = "go"

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	fw, _ := api.firewall(fwID)
	if fw.Labels["team"] != "platform" || fw.Labels[provider.LabelProfile] != "go" {
		t.Errorf("firewall labels = %v, want the profile go, and team kept", fw.Labels)
	}
}

// TestFind_AFailedPageIsNoAnswer: a page of the box's resources that cannot
// be read fails Find, rather than leave the box with what the first pages
// held.
func TestFind_AFailedPageIsNoAnswer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.pageSize = 1

	api.addServer("mybox", "running", ownLabels("mybox"))
	api.addServer("mybox-copy", "running", ownLabels("mybox"))

	api.hook("GET /servers", func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("page") != "2" {
			return false
		}

		writeError(w, http.StatusServiceUnavailable, "unavailable", "injected failure")

		return true
	})

	if b, err := p.Find(context.Background(), defaultConfig(), "mybox"); err == nil {
		t.Errorf("Find = %+v, want the failed page reported", b)
	}

	if b, err := p.List(context.Background(), defaultConfig()); err == nil {
		t.Errorf("List = %v, want the failed page reported", b)
	}
}
