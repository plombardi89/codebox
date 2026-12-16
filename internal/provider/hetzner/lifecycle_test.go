package hetzner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/hetznercloud/hcloud-go/v2/hcloud/schema"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/provider"
)

// testPublicKey returns a fresh authorized_keys line.
func testPublicKey(t *testing.T) string {
	t.Helper()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("converting key: %v", err)
	}

	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// ownLabels returns the labels of a resource of the box name's, created
// with no profile and no settings.
func ownLabels(name string) map[string]string {
	return provider.Labels(name, "", nil)
}

// defaultConfig is the configuration of a box created with the defaults.
func defaultConfig() *Config {
	return &Config{ServerType: DefaultServerType, Location: DefaultLocation, Image: DefaultImage}
}

// createRequest builds a request for creating a new box.
func createRequest(name string) provider.Request {
	return provider.Request{
		Box:    &provider.Box{Name: name, Provider: Name},
		Config: defaultConfig(),
		Create: &provider.CreateInputs{AuthKey: provider.NewSecret("test-key")},
	}
}

// found returns the request p makes of the box "mybox" as Find finds it,
// with cfg, creating the box's VM if create.
func found(t *testing.T, p *hetznerProvider, cfg *Config, create bool) provider.Request {
	t.Helper()

	box, err := p.Find(context.Background(), cfg, "mybox")
	if err != nil || box == nil {
		t.Fatalf("Find(mybox) = %v, %v", box, err)
	}

	req := provider.Request{Box: box, Config: cfg}
	if create {
		req.Create = createRequest(box.Name).Create
	}

	return req
}

func TestUp_CreatesKeyFirewallAndServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest("devbox")
	req.Box.Profile = "python"

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	box := req.Box

	// Every resource says what the box is, and what it was created with.
	want := provider.Labels("devbox", "python", map[string]string{
		"codebox-server-type": DefaultServerType, "codebox-location": DefaultLocation,
	})

	// The firewall has no rules, which denies all inbound traffic: the box
	// is reached over the tailnet.
	if fw, ok := api.firewallByName("codebox-devbox"); !ok {
		t.Error("firewall codebox-devbox was not created")
	} else if !maps.Equal(fw.Labels, want) || len(fw.Rules) != 0 {
		t.Errorf("firewall labels=%v rules=%v, want %v and no rules", fw.Labels, fw.Rules, want)
	}

	id, _ := capturedID(box, KeyServerID)
	if s := api.server(id); !maps.Equal(s.Labels, want) {
		t.Errorf("server labels = %v, want %v", s.Labels, want)
	}

	for _, key := range []string{KeyServerID, KeySSHKeyID, KeyFirewallID} {
		if box.Resources[key] == "" {
			t.Errorf("Resources[%q] not recorded", key)
		}
	}

	if box.Status != provider.StatusUp || box.VMID != strconv.FormatInt(id, 10) {
		t.Errorf("box status %q, VMID %q; want up, with the server's", box.Status, box.VMID)
	}

	if api.serverCount() != 1 || api.sshKeyCount() != 1 || api.firewallCount() != 1 {
		t.Errorf("resources: servers=%d keys=%d firewalls=%d, want 1 each",
			api.serverCount(), api.sshKeyCount(), api.firewallCount())
	}

	creates := api.requestsFor("POST /servers")
	if len(creates) != 1 {
		t.Fatalf("got %d server create requests, want 1", len(creates))
	}

	if !strings.Contains(string(creates[0].Body), `"firewalls":[{"firewall":`) {
		t.Errorf("server was not created with its firewall attached: %s", creates[0].Body)
	}
}

// existingBox returns a request for the box "mybox", whose server already
// exists, as Find finds it.
func existingBox(serverID int64) provider.Request {
	return provider.Request{
		Box: &provider.Box{
			Name:      "mybox",
			Provider:  Name,
			Resources: map[string]string{KeyServerID: strconv.FormatInt(serverID, 10)},
		},
		Config: defaultConfig(),
	}
}

func TestUp_HonorsCancellation(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.blockOn("POST /ssh_keys")

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err := p.Up(ctx, createRequest("mybox"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Up error = %v, want context.DeadlineExceeded", err)
	}
}

// TestUp_PowersOnServerThatSettlesOff covers an 'up' issued while a 'down' is
// still in progress: the server passes through "stopping" and settles "off",
// and must then be started like any stopped server.
func TestUp_PowersOnServerThatSettlesOff(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "stopping", ownLabels("mybox"))

	var gets int

	api.hook("GET /servers/{id}", func(http.ResponseWriter, *http.Request) bool {
		gets++
		if gets == 2 {
			api.setServerStatus(id, "off")
		}

		return false
	})

	req := existingBox(id)

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if s := api.server(id); s.Status != "running" {
		t.Errorf("server status = %q, want running", s.Status)
	}

	if req.Box.Status != provider.StatusUp {
		t.Errorf("box = %+v, want up", req.Box)
	}

	if n := len(api.requestsFor("POST /servers")); n != 0 {
		t.Errorf("resume created %d servers, want 0", n)
	}
}

// TestDelete_CleansUpWithoutAServer covers a box whose creation failed after
// its SSH key and firewall existed but before the server did. Delete must
// still remove both, or they are orphaned and the box cannot be removed.
func TestDelete_CleansUpWithoutAServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.addSSHKey("codebox-mybox", testPublicKey(t), ownLabels("mybox"))
	api.addFirewall("codebox-mybox", ownLabels("mybox"), nil)

	req := found(t, p, defaultConfig(), false)

	if req.Box.Status != provider.StatusIncomplete {
		t.Errorf("Find reports the box %q, want incomplete", req.Box.Status)
	}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if api.sshKeyCount() != 0 || api.firewallCount() != 0 {
		t.Errorf("keys=%d firewalls=%d after Delete, want 0", api.sshKeyCount(), api.firewallCount())
	}

	if len(req.Box.Resources) != 0 {
		t.Errorf("Resources = %v after Delete, want empty", req.Box.Resources)
	}
}

// TestDelete_ReportsIncompleteCleanup ensures a failure to remove the firewall
// is returned rather than logged, so that the user knows the box is not gone,
// and 'rm' again finds what is left of it, and finishes.
func TestDelete_ReportsIncompleteCleanup(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
		t.Fatalf("Up: %v", err)
	}

	api.failOn("DELETE /firewalls/{id}", http.StatusConflict, "conflict")

	if err := p.Delete(context.Background(), found(t, p, defaultConfig(), false)); err == nil {
		t.Fatal("Delete succeeded although the firewall could not be removed")
	}

	api.hook("DELETE /firewalls/{id}", func(http.ResponseWriter, *http.Request) bool { return false })

	if err := p.Delete(context.Background(), found(t, p, defaultConfig(), false)); err != nil {
		t.Fatalf("Delete again: %v", err)
	}

	if api.firewallCount() != 0 || api.serverCount() != 0 || api.sshKeyCount() != 0 {
		t.Error("Delete again left some of the box")
	}
}

// TestDestroyVM_WaitsForServerToDisappear covers --recreate: Up runs straight
// after DestroyVM and reuses the server name, which Hetzner rejects while the
// old server is still listed.
func TestDestroyVM_WaitsForServerToDisappear(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest("mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	api.lingerAfterDelete = 3

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	if api.serverCount() != 0 {
		t.Fatal("DestroyVM returned while the server still existed")
	}

	if req.Box.Resources[KeyServerID] != "" || req.Box.VMID != "" {
		t.Error("the server was kept in the box after DestroyVM")
	}
}

// TestUp_TheFirewallHasNoRules: the box's firewall is created with no rules,
// so that Hetzner denies all inbound traffic; a rebuild reuses it as it is.
func TestUp_TheFirewallHasNoRules(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
		t.Fatalf("Up: %v", err)
	}

	creates := api.requestsFor("POST /firewalls")
	if len(creates) != 1 || strings.Contains(string(creates[0].Body), `"direction"`) {
		t.Fatalf("firewall creates = %q, want one with no rules", creates)
	}

	if err := p.DestroyVM(context.Background(), found(t, p, defaultConfig(), false)); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	if err := p.Up(context.Background(), found(t, p, defaultConfig(), true)); err != nil {
		t.Fatalf("Up after DestroyVM: %v", err)
	}

	if n := len(api.requestsFor("POST /firewalls")) + len(api.requestsFor("POST /firewalls/{id}/actions/set_rules")); n != 1 {
		t.Errorf("firewall writes = %d, want the first create alone", n)
	}
}

// TestUp_RefusesAFirewallWithRules: a box's firewall that has rules, which
// codebox never makes, lets something in: the box's server is not created
// behind it.
func TestUp_RefusesAFirewallWithRules(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	rule := schema.FirewallRule{Direction: "in", Protocol: "tcp", Port: hcloud.Ptr("22"), SourceIPs: []string{"0.0.0.0/0"}}
	api.addFirewall("codebox-mybox", ownLabels("mybox"), []schema.FirewallRule{rule})

	if err := p.Up(context.Background(), found(t, p, defaultConfig(), true)); !errors.Is(err, errFirewallChanged) {
		t.Errorf("Up = %v, want errFirewallChanged", err)
	}

	if n := len(api.requestsFor("POST /servers")); n != 0 {
		t.Error("a server was created behind a firewall with rules")
	}
}

// TestUp_RebuildKeepsTheServerTypeAndLocation covers rebuilding a box: it
// keeps the server type and location it was created with unless others are
// given explicitly, and labels the box with whichever it used, for the next
// rebuild -- from the moment the old server is destroyed, so that a rebuild
// cut short there is finished with them.
func TestUp_RebuildKeepsTheServerTypeAndLocation(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
		t.Fatalf("Up: %v", err)
	}

	// rebuild deletes the box's server and brings the box up with cfg.
	rebuild := func(cfg *Config, wantType, wantLocation string) {
		t.Helper()

		if err := p.DestroyVM(context.Background(), found(t, p, cfg, false)); err != nil {
			t.Fatalf("DestroyVM: %v", err)
		}

		req := found(t, p, defaultConfig(), true)
		if got := req.Box.Resources; got[KeyServerType] != wantType || got[KeyLocation] != wantLocation {
			t.Errorf("Find reports %v once the server is destroyed, want %s in %s", got, wantType, wantLocation)
		}

		req.Config = cfg

		want := []provider.Detail{{Label: "Location", Value: wantLocation}, {Label: "Size", Value: wantType}}
		if details := cfg.CreationDetails(req.Box); !slices.Equal(details, want) {
			t.Errorf("rebuild description %v, want %v", details, want)
		}

		var steps []string

		req.Progress = func(label string) { steps = append(steps, label) }

		if err := p.Up(context.Background(), req); err != nil {
			t.Fatalf("Up: %v", err)
		}

		if !slices.Equal(steps, []string{"Creating virtual machine"}) {
			t.Errorf("rebuild steps %q should skip the existing SSH key and firewall", steps)
		}

		id, _ := capturedID(req.Box, KeyServerID)
		if s := api.server(id); s.ServerType.Name != wantType || s.Location.Name != wantLocation {
			t.Errorf("server type=%q location=%q, want %s in %s",
				s.ServerType.Name, s.Location.Name, wantType, wantLocation)
		}
	}

	explicit := func(serverType, location string) *Config {
		return &Config{
			ServerType: serverType, ServerTypeSet: true,
			Location: location, LocationSet: true,
			Image: DefaultImage,
		}
	}

	rebuild(explicit("cpx31", "fsn1"), "cpx31", "fsn1")

	// Without explicit settings, the rebuild keeps the recorded ones.
	rebuild(&Config{ServerType: DefaultServerType, Location: DefaultLocation, Image: DefaultImage}, "cpx31", "fsn1")

	// Explicit settings replace them.
	rebuild(explicit("cpx41", "nbg1"), "cpx41", "nbg1")

	if got := found(t, p, defaultConfig(), false).Box.Resources; got[KeyLocation] != "nbg1" ||
		got[KeyServerType] != "cpx41" {
		t.Errorf("Find reports %v, want the explicit settings", got)
	}
}

// TestDown_ShutsTheGuestDown covers stopping a running server. Its guest is
// asked to shut down and given time to, because cutting the power loses
// whatever it had not yet written to disk; only a guest that does not stop in
// time has its power cut, and the log says so.
func TestDown_ShutsTheGuestDown(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name          string
		shutdownPolls int
		wantActions   []string
	}{
		{"the guest shuts down", 2, []string{"shutdown"}},
		{"the guest ignores the shutdown", -1, []string{"shutdown", "poweroff"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)
			api.shutdownPolls = tc.shutdownPolls

			var logs bytes.Buffer

			p.log = slog.New(slog.NewTextHandler(&logs, nil))

			if tc.shutdownPolls < 0 {
				// One poll is enough for a guest that never stops.
				p.timing.statusPoll = p.timing.shutdownDeadline
			}

			id := api.addServer("mybox", "running", ownLabels("mybox"))
			req := existingBox(id)

			if err := p.Down(context.Background(), req); err != nil {
				t.Fatalf("Down: %v", err)
			}

			if got := api.serverActions(); !slices.Equal(got, tc.wantActions) {
				t.Errorf("server actions = %v, want %v", got, tc.wantActions)
			}

			if got := api.server(id).Status; got != "off" {
				t.Errorf("server status = %q, want off", got)
			}

			if req.Box.Status != provider.StatusDown {
				t.Errorf("Status = %q, want down", req.Box.Status)
			}

			wantPowerCut := slices.Contains(tc.wantActions, "poweroff")
			if got := strings.Contains(logs.String(), "powering it off"); got != wantPowerCut {
				t.Errorf("log reports a power cut = %v, want %v:\n%s", got, wantPowerCut, logs.String())
			}
		})
	}
}

// TestDown_LeavesAStoppedServerAlone covers 'down' on a box that is already
// stopped, which the CLI no longer skips: it is recorded as stopped and its
// server is sent nothing.
func TestDown_LeavesAStoppedServerAlone(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "off", ownLabels("mybox"))
	req := existingBox(id)
	req.Box.Status = provider.StatusUp

	if err := p.Down(context.Background(), req); err != nil {
		t.Fatalf("Down: %v", err)
	}

	if got := api.serverActions(); len(got) != 0 {
		t.Errorf("server actions = %v, want none", got)
	}

	if req.Box.Status != provider.StatusDown {
		t.Errorf("Status = %q, want down", req.Box.Status)
	}
}

func TestDown_SurfacesAPIErrors(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", ownLabels("mybox"))
	req := existingBox(id)

	api.failOn("POST /servers/{id}/actions/{action}", http.StatusLocked, "locked")

	if err := p.Down(context.Background(), req); err == nil {
		t.Fatal("Down succeeded although the shutdown was refused")
	}

	if req.Box.Status == provider.StatusDown {
		t.Error("the box was recorded as stopped although it is still running")
	}
}

// TestCheckRebuild_SaysWhatIsWrong covers 'up --recreate' with settings the
// new server cannot be created with: the error names what to change, and the
// lookups behind it are reads only.
func TestCheckRebuild_SaysWhatIsWrong(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		cfg     *Config
		wantErr string
	}{
		"an empty server type": {
			&Config{ServerTypeSet: true, Location: DefaultLocation, Image: DefaultImage},
			"--hetzner-server-type must not be empty",
		},
		"an unknown server type": {
			&Config{ServerType: "cx999", ServerTypeSet: true, Location: DefaultLocation, Image: DefaultImage},
			`server type "cx999" does not exist`,
		},
		"a server type the location lacks": {
			&Config{ServerType: "cax11", ServerTypeSet: true, Location: "nbg1", LocationSet: true, Image: DefaultImage},
			"not available in nbg1",
		},
		"an unknown location": {
			&Config{ServerType: DefaultServerType, Location: "atlantis", LocationSet: true, Image: DefaultImage},
			`location "atlantis" does not exist`,
		},
		"an image for another architecture": {
			&Config{ServerType: "cax11", ServerTypeSet: true, Location: "fsn1", LocationSet: true, Image: "fedora-x86-only"},
			`image "fedora-x86-only" does not exist at Hetzner for arm servers`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)
			req := createRequest("mybox")
			req.Config = tc.cfg

			if err := p.CheckRebuild(context.Background(), req); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("CheckRebuild error = %v, want one mentioning %q", err, tc.wantErr)
			}

			if api.writeCount() != 0 {
				t.Error("CheckRebuild changed something")
			}
		})
	}

	p, api := newTestProvider(t)
	req := createRequest("mybox")
	req.Create.Packages = []string{strings.Repeat("a", 64<<10)}

	if err := p.CheckRebuild(t.Context(), req); err == nil || !strings.Contains(err.Error(), "exceeds") || api.writeCount() != 0 {
		t.Errorf("CheckRebuild = %v, want oversized cloud-init refused before any writes", err)
	}

	// A lookup that fails is no answer, and is reported as such.
	api.failOn("GET /server_types", http.StatusServiceUnavailable, "unavailable")

	if err := p.CheckRebuild(context.Background(), createRequest("mybox")); err == nil {
		t.Error("CheckRebuild succeeded although the server type could not be looked up")
	}
}

// TestCheckRebuild_OfABoxWhoseResourcesAreGone covers 'up --recreate' of a
// box all of whose resources were deleted since it was found: it is checked
// as the box created afresh, and is left as it was found.
func TestCheckRebuild_OfABoxWhoseResourcesAreGone(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)

	if err := p.Up(context.Background(), createRequest("mybox")); err != nil {
		t.Fatalf("Up: %v", err)
	}

	req := found(t, p, defaultConfig(), true)

	api.mu.Lock()
	clear(api.servers)
	clear(api.sshKeys)
	clear(api.firewalls)
	api.mu.Unlock()

	was := maps.Clone(req.Box.Resources)
	writes := api.writeCount()

	if err := p.CheckRebuild(context.Background(), req); err != nil {
		t.Errorf("CheckRebuild: %v", err)
	}

	if !maps.Equal(req.Box.Resources, was) {
		t.Errorf("CheckRebuild changed the box to %v, from %v", req.Box.Resources, was)
	}

	// Created afresh, the box would take another's server of its name.
	api.addServer("mybox", "running", map[string]string{"owner": "someone"})

	if err := p.CheckRebuild(context.Background(), req); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("CheckRebuild = %v, want another box's server refused", err)
	}

	if api.writeCount() != writes {
		t.Error("CheckRebuild changed something")
	}
}

// TestDown_BoundsTheWholeGracePeriod covers a shutdown whose action never
// completes, as when the API is slow to deliver it. The grace period a guest
// is given covers the wait for the action as much as the wait for the
// server to be off, so 'down' still cuts the power once it is over -- unless
// the guest stopped meanwhile, which the server is read again to see.
func TestDown_BoundsTheWholeGracePeriod(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		shutdownPolls int
		wantActions   []string
	}{
		"the guest ignores the shutdown": {-1, []string{"shutdown", "poweroff"}},
		"the guest shuts down":           {0, []string{"shutdown"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)
			api.shutdownPolls = tc.shutdownPolls
			api.stallShutdown = true

			id := api.addServer("mybox", "running", ownLabels("mybox"))
			req := existingBox(id)

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			if err := p.Down(ctx, req); err != nil {
				t.Fatalf("Down should finish within the shutdown grace period: %v", err)
			}

			if got := api.serverActions(); !slices.Equal(got, tc.wantActions) {
				t.Errorf("server actions = %v, want %v", got, tc.wantActions)
			}

			if api.server(id).Status != "off" || req.Box.Status != provider.StatusDown {
				t.Errorf("server %q, box %q; want both stopped", api.server(id).Status, req.Box.Status)
			}
		})
	}
}

// TestDown_KeepsTheCallersCancellationApart covers a 'down' canceled during
// the grace period, by Ctrl-C or --timeout: that is not the grace period
// running out, and the guest's power is not cut.
func TestDown_KeepsTheCallersCancellationApart(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.shutdownPolls = -1
	api.stallShutdown = true
	api.blockOn("GET /actions")

	p.timing.shutdownDeadline = time.Hour

	id := api.addServer("mybox", "running", ownLabels("mybox"))
	req := existingBox(id)

	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()

	if err := p.Down(ctx, req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Down error = %v, want the caller's deadline", err)
	}

	if len(api.requestsFor("GET /actions")) == 0 {
		t.Fatal("the caller's deadline expired before the shutdown action was polled")
	}

	if got := api.serverActions(); !slices.Equal(got, []string{"shutdown"}) {
		t.Errorf("server actions = %v, want only the shutdown", got)
	}

	if req.Box.Status == provider.StatusDown {
		t.Error("the box was recorded as stopped")
	}
}
