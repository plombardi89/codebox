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

// createRequest builds a request for creating a new box.
func createRequest(t *testing.T, name string) provider.Request {
	t.Helper()

	return provider.Request{
		Box:          &state.Box{Name: name, Provider: Name},
		Config:       &Config{ServerType: DefaultServerType, Location: DefaultLocation, Image: DefaultImage},
		SSHPublicKey: testPublicKey(t),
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

// existingBox returns a request for the box "mybox", whose server already
// exists.
func existingBox(serverID int64) provider.Request {
	return provider.Request{
		Box: &state.Box{
			Name:         "mybox",
			Provider:     Name,
			ProviderData: map[string]string{KeyServerID: strconv.FormatInt(serverID, 10)},
		},
	}
}

func TestUp_HonoursCancellation(t *testing.T) {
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

func TestStatus_ReflectsServerState(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)
	req := existingBox(id)

	if err := p.Status(context.Background(), req); err != nil {
		t.Fatalf("Status: %v", err)
	}

	if req.Box.Status != state.StatusUp {
		t.Errorf("Status = %q, want up", req.Box.Status)
	}

	api.setServerStatus(id, "off")

	if err := p.Status(context.Background(), req); err != nil {
		t.Fatalf("Status: %v", err)
	}

	if req.Box.Status != state.StatusDown {
		t.Errorf("Status = %q, want down", req.Box.Status)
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
	id := api.addServer("mybox", "stopping", nil)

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
	key := api.addSSHKey("codebox-mybox", testPublicKey(t), boxLabels("mybox", ""))
	fwID := api.addFirewall("codebox-mybox", boxLabels("mybox", ""), nil)

	req := provider.Request{Box: &state.Box{
		Name: "mybox",
		ProviderData: map[string]string{
			KeySSHKeyID:   strconv.FormatInt(key.ID, 10),
			KeyFirewallID: strconv.FormatInt(fwID, 10),
		},
	}}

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

// TestUp_RecreatesIntoAnEmptyFirewall is the --recreate path with the default
// Tailscale configuration: the firewall already exists with no rules, and
// updating it to "still no rules" must send an empty list rather than
// "rules": null, which the API rejects.
func TestUp_RecreatesIntoAnEmptyFirewall(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up after DestroyVM: %v", err)
	}

	sets := api.requestsFor("POST /firewalls/{id}/actions/set_rules")
	if len(sets) == 0 {
		t.Fatal("recreate did not update the existing firewall")
	}

	if body := string(sets[len(sets)-1].Body); !strings.Contains(body, `"rules":[]`) {
		t.Errorf("set_rules body = %s, want an empty rule list", body)
	}
}

// TestUp_ResumeOfAMissingServerAsksForACreate covers resuming a box whose
// server was deleted out of band. Resuming carries no cloud-init document, so
// the provider must ask for a full create request rather than build a server
// without one.
func TestUp_ResumeOfAMissingServerAsksForACreate(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := existingBox(424242)

	if err := p.Up(context.Background(), req); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Fatalf("Up error = %v, want ErrNeedsCreate", err)
	}

	if req.Box.ProviderData[KeyServerID] != "" {
		t.Error("the stale server_id was kept")
	}

	if api.serverCount() != 0 || api.sshKeyCount() != 0 || api.firewallCount() != 0 {
		t.Error("resources were created without a create request")
	}
}

// TestRecordedServerNotFound covers a box whose recorded server is not found.
// A server deleted in the console leaves the box's firewall behind, and the
// box carries on without the server. A token for another Hetzner project finds
// nothing the box recorded; acting on "the server is gone" there would build a
// duplicate VM, or forget one that is still running and billed, so Up, Down
// and Delete refuse and say why.
func TestRecordedServerNotFound(t *testing.T) {
	t.Parallel()

	ops := []struct {
		name string
		run  func(*hetznerProvider, provider.Request) error

		// whenDeleted is what the operation returns when only the server
		// was deleted.
		whenDeleted error
	}{
		{"Up", func(p *hetznerProvider, req provider.Request) error {
			return p.Up(context.Background(), req)
		}, provider.ErrNeedsCreate},
		{"Down", func(p *hetznerProvider, req provider.Request) error {
			return p.Down(context.Background(), req)
		}, nil},
		{"Delete", func(p *hetznerProvider, req provider.Request) error {
			return p.Delete(context.Background(), req)
		}, nil},
	}

	recordedBox := func(serverID, keyID, firewallID int64) provider.Request {
		return provider.Request{Box: &state.Box{
			Name:   "mybox",
			Status: state.StatusUp,
			ProviderData: map[string]string{
				KeyServerID:   strconv.FormatInt(serverID, 10),
				KeySSHKeyID:   strconv.FormatInt(keyID, 10),
				KeyFirewallID: strconv.FormatInt(firewallID, 10),
			},
		}}
	}

	for _, op := range ops {
		t.Run(op.name+"/in another project", func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)
			req := recordedBox(424242, 424243, 424244)
			recorded := maps.Clone(req.Box.ProviderData)

			err := op.run(p, req)
			if err == nil || errors.Is(err, provider.ErrNeedsCreate) || !strings.Contains(err.Error(), "HCLOUD_TOKEN") {
				t.Fatalf("%s error = %v, want one naming HCLOUD_TOKEN", op.name, err)
			}

			for _, hint := range []string{"codebox up mybox --recreate", "codebox rm mybox --forget"} {
				if !strings.Contains(err.Error(), hint) {
					t.Errorf("%s error = %v, want it to suggest %q", op.name, err, hint)
				}
			}

			if !maps.Equal(req.Box.ProviderData, recorded) || req.Box.Status != state.StatusUp {
				t.Errorf("box = %+v, want it unchanged", req.Box)
			}

			if api.serverCount() != 0 || api.sshKeyCount() != 0 || api.firewallCount() != 0 {
				t.Error("resources were created")
			}
		})

		t.Run(op.name+"/deleted out of band", func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)
			fwID := api.addFirewall("codebox-mybox", boxLabels("mybox", ""), nil)
			req := recordedBox(424242, 424243, fwID)

			if err := op.run(p, req); !errors.Is(err, op.whenDeleted) {
				t.Fatalf("%s error = %v, want %v", op.name, err, op.whenDeleted)
			}
		})
	}

	// The error's advice: --recreate builds the box afresh in this project.
	t.Run("recreate in another project", func(t *testing.T) {
		t.Parallel()

		p, api := newTestProvider(t)
		req := createRequest(t, "mybox")
		req.Box.ProviderData = recordedBox(424242, 424243, 424244).Box.ProviderData

		if err := p.DestroyVM(context.Background(), req); err != nil {
			t.Fatalf("DestroyVM: %v", err)
		}

		if err := p.Up(context.Background(), req); err != nil {
			t.Fatalf("Up: %v", err)
		}

		if api.serverCount() != 1 || req.Box.ProviderData[KeyServerID] == "424242" {
			t.Errorf("servers = %d, server_id = %s; want a new server recorded",
				api.serverCount(), req.Box.ProviderData[KeyServerID])
		}
	})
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

			id := api.addServer("mybox", "running", nil)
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
	id := api.addServer("mybox", "off", nil)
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

// TestDown_ServerAlreadyGone covers a server deleted out of band: there is
// nothing to stop, which is not an error.
func TestDown_ServerAlreadyGone(t *testing.T) {
	t.Parallel()

	p, _ := newTestProvider(t)
	req := existingBox(424242)

	if err := p.Down(context.Background(), req); err != nil {
		t.Fatalf("Down: %v", err)
	}

	if req.Box.Status != state.StatusDown {
		t.Errorf("Status = %q, want down", req.Box.Status)
	}
}

func TestDown_SurfacesAPIErrors(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)
	req := existingBox(id)

	api.failOn("POST /servers/{id}/actions/{action}", http.StatusLocked, "locked")

	if err := p.Down(context.Background(), req); err == nil {
		t.Fatal("Down succeeded although the shutdown was refused")
	}

	if req.Box.Status == state.StatusDown {
		t.Error("the box was recorded as stopped although it is still running")
	}
}
