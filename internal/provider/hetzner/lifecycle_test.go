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
	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	st := req.Box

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

// existingBox returns a request for a box whose server already exists.
func existingBox(name string, serverID int64) provider.Request {
	return provider.Request{
		Box: &state.Box{
			Name:         name,
			Provider:     Name,
			ProviderData: map[string]string{KeyServerID: strconv.FormatInt(serverID, 10)},
		},
	}
}

func TestUp_PowersOnStoppedServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "off", nil)
	req := existingBox("mybox", id)

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if s, _ := api.server(id); s.Status != "running" {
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
	req := existingBox("mybox", id)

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
