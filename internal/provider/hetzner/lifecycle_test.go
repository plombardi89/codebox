package hetzner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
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

	if fw, ok := api.firewallByName("codebox-devbox"); !ok {
		t.Error("firewall codebox-devbox was not created")
	} else if fw.Labels["codebox-box"] != "devbox" {
		t.Errorf("firewall labels = %v, want codebox-box=devbox", fw.Labels)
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

func TestUp_PowersOnStoppedServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "off", nil)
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

func TestUp_SurfacesAPIErrors(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.failOn("POST /ssh_keys", http.StatusForbidden, "forbidden")

	err := p.Up(context.Background(), createRequest(t, "mybox"))
	if err == nil {
		t.Fatal("Up succeeded despite the API rejecting the SSH key")
	}

	if api.serverCount() != 0 {
		t.Error("a server was created after an earlier step failed")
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
// while waiting for the create action used to return before server_id was
// recorded, leaving a running, billed server with no local record.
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
// which used to fail instead of being started.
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
}

// TestDelete_CleansUpWithoutAServer covers a box whose creation failed after
// its SSH key and firewall existed but before the server did. Delete used to
// fail with "server_id not found", leaving both resources orphaned and the
// box impossible to remove.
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
// updating it to "still no rules" used to send "rules": null, which the API
// rejects.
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

// TestRevokeSSH_LastAllowanceEmptiesTheFirewall covers closing a break-glass
// grant, including the automatic revoke at the end of 'firewall allow --ttl'.
func TestRevokeSSH_LastAllowanceEmptiesTheFirewall(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if _, err := p.AllowSSH(context.Background(), req, "203.0.113.7/32"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	if _, err := p.RevokeSSH(context.Background(), req, "203.0.113.7/32"); err != nil {
		t.Fatalf("RevokeSSH of the last allowance: %v", err)
	}

	fw, _ := api.firewallByName("codebox-mybox")
	if len(fw.Rules) != 0 {
		t.Errorf("firewall still has %d rules after revoking the last allowance", len(fw.Rules))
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

// TestUp_RebuildKeepsTheServerTypeAndLocation covers rebuilding a box without
// repeating the flags it was created with: it was silently rebuilt in the
// default location, on the default server type.
func TestUp_RebuildKeepsTheServerTypeAndLocation(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	req.Config = &Config{
		ServerType: "cpx31", ServerTypeSet: true,
		Location: "fsn1", LocationSet: true,
		Image: DefaultImage,
	}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	req.Config = &Config{ServerType: DefaultServerType, Location: DefaultLocation, Image: DefaultImage}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("rebuilding Up: %v", err)
	}

	server := api.server(recordedServerID(req.Box))
	if server.ServerType.Name != "cpx31" || server.Location.Name != "fsn1" {
		t.Errorf("rebuilt server type=%q location=%q, want cpx31 in fsn1",
			server.ServerType.Name, server.Location.Name)
	}
}

func TestUp_ExplicitSettingsChangeARebuiltServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if err := p.DestroyVM(context.Background(), req); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	req.Config = &Config{
		ServerType: "cpx41", ServerTypeSet: true,
		Location: "nbg1", LocationSet: true,
		Image: DefaultImage,
	}

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("rebuilding Up: %v", err)
	}

	server := api.server(recordedServerID(req.Box))
	if server.ServerType.Name != "cpx41" || server.Location.Name != "nbg1" {
		t.Errorf("rebuilt server type=%q location=%q, want the explicit cpx41 in nbg1",
			server.ServerType.Name, server.Location.Name)
	}

	if req.Box.ProviderData[KeyLocation] != "nbg1" || req.Box.ProviderData[KeyServerType] != "cpx41" {
		t.Errorf("recorded %v, want the new settings", req.Box.ProviderData)
	}
}

func TestDown_PowersOffTheServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)
	req := existingBox(id)

	if err := p.Down(context.Background(), req); err != nil {
		t.Fatalf("Down: %v", err)
	}

	if got := api.server(id).Status; got != "off" {
		t.Errorf("server status = %q, want off", got)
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
		t.Fatal("Down succeeded although the power-off was refused")
	}

	if req.Box.Status == state.StatusDown {
		t.Error("the box was recorded as stopped although it is still running")
	}
}
