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
	"github.com/plombardi89/codebox/internal/state"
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

// testKeyID returns the key ID of a public key.
func testKeyID(t *testing.T, publicKey string) string {
	t.Helper()

	id, err := provider.KeyID(publicKey)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	return id
}

// createRequest builds a request for creating a new box.
func createRequest(t *testing.T, name string) provider.Request {
	t.Helper()

	pub := testPublicKey(t)

	return provider.Request{
		Box:          &state.Box{Name: name, Provider: Name},
		Config:       &Config{ServerType: DefaultServerType, Location: DefaultLocation, Image: DefaultImage},
		SSHPublicKey: pub,
		KeyID:        testKeyID(t, pub),
		UserData:     provider.NewSecret("#cloud-config\n"),
	}
}

func TestUp_CreatesKeyFirewallAndServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "devbox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	st := req.Box

	// With no allowed ranges the firewall has no rules, which denies all
	// inbound traffic: the box is reached over Tailscale.
	if fw, ok := api.firewallByName("codebox-devbox"); !ok {
		t.Error("firewall codebox-devbox was not created")
	} else if fw.Labels["codebox-box"] != "devbox" || len(fw.Rules) != 0 {
		t.Errorf("firewall labels=%v rules=%v, want codebox-box=devbox and no rules", fw.Labels, fw.Rules)
	}

	for _, key := range []string{KeyServerID, KeySSHKeyID, KeyFirewallID} {
		if st.ProviderData[key] == "" {
			t.Errorf("ProviderData[%q] not recorded", key)
		}
	}

	if st.Status != state.StatusUp {
		t.Errorf("Status = %q, want %q", st.Status, state.StatusUp)
	}

	if st.IP == "" {
		t.Error("IP not recorded")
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

// testBoxKeyID is the key ID of the box "mybox" that existingBox returns.
const testBoxKeyID = "fedcba9876543210"

// existingBox returns a request for the box "mybox", whose server already
// exists.
func existingBox(serverID int64) provider.Request {
	return provider.Request{
		Box: &state.Box{
			Name:         "mybox",
			Provider:     Name,
			ProviderData: map[string]string{KeyServerID: strconv.FormatInt(serverID, 10)},
		},
		KeyID: testBoxKeyID,
	}
}

func TestUp_HonorsCancellation(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.blockOn("POST /ssh_keys")

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err := p.Up(ctx, createRequest(t, "mybox"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Up error = %v, want context.DeadlineExceeded", err)
	}
}

// TestUp_RecordsServerBeforeWaiting is the orphaned-VM case: an interrupt
// while waiting for the create action must not leave a running, billed server
// with no local record.
func TestUp_RecordsServerBeforeWaiting(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.pendingActions = true
	api.blockOn("GET /actions")

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	req := createRequest(t, "mybox")

	if err := p.Up(ctx, req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Up error = %v, want context.DeadlineExceeded", err)
	}

	if api.serverCount() != 1 {
		t.Fatalf("servers = %d, want the one created before the interrupt", api.serverCount())
	}

	if req.Box.ProviderData[KeyServerID] == "" {
		t.Error("server_id was not recorded before waiting; the created server is orphaned")
	}
}

func TestUp_RecordsServerWhenANextActionFails(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.nextActionStatus = "error"

	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up succeeded despite a failed next action")
	}

	if req.Box.ProviderData[KeyServerID] == "" {
		t.Error("server_id was not recorded; the created server is orphaned")
	}
}

// TestUp_PowersOnServerThatSettlesOff covers an 'up' issued while a 'down' is
// still in progress: the server passes through "stopping" and settles "off",
// and must then be started like any stopped server.
func TestUp_PowersOnServerThatSettlesOff(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "stopping", provider.OwnerLabels("mybox", testBoxKeyID))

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

	if req.Box.Status != state.StatusUp || req.Box.IP == "" {
		t.Errorf("box = %+v, want up with an IP", req.Box)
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
	key := api.addSSHKey("codebox-mybox", testPublicKey(t), provider.OwnerLabels("mybox", testBoxKeyID))
	fwID := api.addFirewall("codebox-mybox", provider.OwnerLabels("mybox", testBoxKeyID), nil)

	req := provider.Request{Box: &state.Box{
		Name: "mybox",
		ProviderData: map[string]string{
			KeySSHKeyID:   strconv.FormatInt(key.ID, 10),
			KeyFirewallID: strconv.FormatInt(fwID, 10),
		},
	}, KeyID: testBoxKeyID}

	if err := p.Delete(context.Background(), req); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if api.sshKeyCount() != 0 || api.firewallCount() != 0 {
		t.Errorf("keys=%d firewalls=%d after Delete, want 0", api.sshKeyCount(), api.firewallCount())
	}

	if len(req.Box.ProviderData) != 0 {
		t.Errorf("ProviderData = %v after Delete, want empty", req.Box.ProviderData)
	}
}

// TestDelete_ReportsIncompleteCleanup ensures a failure to remove the firewall
// is returned rather than logged, so the caller keeps the local record needed
// to retry.
func TestDelete_ReportsIncompleteCleanup(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	api.failOn("DELETE /firewalls/{id}", http.StatusConflict, "conflict")

	if err := p.Delete(context.Background(), req); err == nil {
		t.Fatal("Delete succeeded although the firewall could not be removed")
	}

	if req.Box.ProviderData[KeyFirewallID] == "" {
		t.Error("firewall_id was cleared although the firewall still exists")
	}

	if req.Box.ProviderData[KeyServerID] != "" {
		t.Error("server_id was kept although the server was deleted")
	}
}

// TestDestroyVM_WaitsForServerToDisappear covers --recreate: Up runs straight
// after DestroyVM and reuses the server name, which Hetzner rejects while the
// old server is still listed.
func TestDestroyVM_WaitsForServerToDisappear(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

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

	if req.Box.ProviderData[KeyServerID] != "" {
		t.Error("server_id was kept after DestroyVM")
	}
}

// TestUp_TheFirewallHasNoRules: the box's firewall is created with no rules,
// so that Hetzner denies all inbound traffic; a rebuild reuses it as it is.
func TestUp_TheFirewallHasNoRules(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	creates := api.requestsFor("POST /firewalls")
	if len(creates) != 1 || strings.Contains(string(creates[0].Body), `"direction"`) {
		t.Fatalf("firewall creates = %q, want one with no rules", creates)
	}

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	if err := p.Up(context.Background(), req); err != nil {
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
	req := createRequest(t, "mybox")
	rule := schema.FirewallRule{Direction: "in", Protocol: "tcp", Port: hcloud.Ptr("22"), SourceIPs: []string{"0.0.0.0/0"}}
	api.addFirewall("codebox-mybox", provider.OwnerLabels("mybox", req.KeyID), []schema.FirewallRule{rule})

	if err := p.Up(context.Background(), req); !errors.Is(err, errFirewallChanged) {
		t.Errorf("Up = %v, want errFirewallChanged", err)
	}

	if n := len(api.requestsFor("POST /servers")); n != 0 {
		t.Error("a server was created behind a firewall with rules")
	}
}

// TestUp_RebuildKeepsTheServerTypeAndLocation covers rebuilding a box: it
// keeps the server type and location it was created with unless others are
// given explicitly, and records whichever it used for the next rebuild.
func TestUp_RebuildKeepsTheServerTypeAndLocation(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	// rebuild deletes the box's server, if it has one, and brings the box up
	// with cfg.
	rebuild := func(cfg *Config, wantType, wantLocation string) {
		t.Helper()

		if err := p.DestroyVM(context.Background(), req); err != nil {
			t.Fatalf("DestroyVM: %v", err)
		}

		req.Config = cfg
		if err := p.Up(context.Background(), req); err != nil {
			t.Fatalf("Up: %v", err)
		}

		if s := api.server(recordedServerID(req.Box)); s.ServerType.Name != wantType || s.Location.Name != wantLocation {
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

	if req.Box.ProviderData[KeyLocation] != "nbg1" || req.Box.ProviderData[KeyServerType] != "cpx41" {
		t.Errorf("recorded %v, want the explicit settings", req.Box.ProviderData)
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
				p.timing.shutdownDeadline = 10 * time.Millisecond
			}

			id := api.addServer("mybox", "running", provider.OwnerLabels("mybox", testBoxKeyID))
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

			if req.Box.Status != state.StatusDown {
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
	id := api.addServer("mybox", "off", provider.OwnerLabels("mybox", testBoxKeyID))
	req := existingBox(id)
	req.Box.Status = state.StatusUp

	if err := p.Down(context.Background(), req); err != nil {
		t.Fatalf("Down: %v", err)
	}

	if got := api.serverActions(); len(got) != 0 {
		t.Errorf("server actions = %v, want none", got)
	}

	if req.Box.Status != state.StatusDown {
		t.Errorf("Status = %q, want down", req.Box.Status)
	}
}

func TestDown_SurfacesAPIErrors(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", provider.OwnerLabels("mybox", testBoxKeyID))
	req := existingBox(id)

	api.failOn("POST /servers/{id}/actions/{action}", http.StatusLocked, "locked")

	if err := p.Down(context.Background(), req); err == nil {
		t.Fatal("Down succeeded although the shutdown was refused")
	}

	if req.Box.Status == state.StatusDown {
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
			req := createRequest(t, "mybox")
			req.Config = tc.cfg

			if err := p.CheckRebuild(context.Background(), req); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("CheckRebuild error = %v, want one mentioning %q", err, tc.wantErr)
			}

			if api.writeCount() != 0 {
				t.Error("CheckRebuild changed something")
			}
		})
	}

	// A lookup that fails is no answer, and is reported as such.
	p, api := newTestProvider(t)
	api.failOn("GET /server_types", http.StatusServiceUnavailable, "unavailable")

	if err := p.CheckRebuild(context.Background(), createRequest(t, "mybox")); err == nil {
		t.Error("CheckRebuild succeeded although the server type could not be looked up")
	}
}

// TestCheckRebuild_OfABoxWhoseResourcesAreGone covers 'up --recreate' of a
// box none of whose resources exist, which creates the box afresh: it is
// checked as the box created afresh, and its record is left as it is.
func TestCheckRebuild_OfABoxWhoseResourcesAreGone(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	api.mu.Lock()
	clear(api.servers)
	clear(api.sshKeys)
	clear(api.firewalls)
	api.mu.Unlock()

	recorded := maps.Clone(req.Box.ProviderData)
	writes := api.writeCount()

	if err := p.CheckRebuild(context.Background(), req); err != nil {
		t.Errorf("CheckRebuild: %v", err)
	}

	if !maps.Equal(req.Box.ProviderData, recorded) {
		t.Errorf("CheckRebuild changed the box's record to %v, from %v", req.Box.ProviderData, recorded)
	}

	// Created afresh, the box would take another box's server of its name.
	api.addServer("mybox", "running", provider.OwnerLabels("mybox", "0123456789abcdef"))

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
			api.stuckCommands = map[string]bool{"shutdown": true}
			p.timing.shutdownDeadline = 50 * time.Millisecond

			id := api.addServer("mybox", "running", provider.OwnerLabels("mybox", testBoxKeyID))
			req := existingBox(id)

			done := make(chan error, 1)

			go func() { done <- p.Down(context.Background(), req) }()

			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("Down: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Down waited on the shutdown action past the grace period")
			}

			if got := api.serverActions(); !slices.Equal(got, tc.wantActions) {
				t.Errorf("server actions = %v, want %v", got, tc.wantActions)
			}

			if api.server(id).Status != "off" || req.Box.Status != state.StatusDown {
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
	api.stuckCommands = map[string]bool{"shutdown": true}
	p.timing.shutdownDeadline = time.Hour

	id := api.addServer("mybox", "running", provider.OwnerLabels("mybox", testBoxKeyID))
	req := existingBox(id)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	if err := p.Down(ctx, req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Down error = %v, want the caller's deadline", err)
	}

	if got := api.serverActions(); !slices.Equal(got, []string{"shutdown"}) {
		t.Errorf("server actions = %v, want only the shutdown", got)
	}

	if req.Box.Status == state.StatusDown {
		t.Error("the box was recorded as stopped")
	}
}
