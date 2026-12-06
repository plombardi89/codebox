package hetzner

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/hetznercloud/hcloud-go/v2/hcloud/schema"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// ownLabels returns the labels the request's box would put on its resources.
func ownLabels(t *testing.T, req provider.Request) map[string]string {
	t.Helper()

	key, err := provider.KeyID(req.SSHPublicKey)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	return boxLabels(req.Box.Name, key)
}

func TestBoxLabels_AreValidHetznerLabels(t *testing.T) {
	t.Parallel()

	key, err := provider.KeyID(testPublicKey(t))
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	labels := map[string]any{}
	for k, v := range boxLabels("a-55-character-box-name-is-the-longest-codebox-accepts", key) {
		labels[k] = v
	}

	if ok, err := hcloud.ValidateResourceLabels(labels); !ok {
		t.Errorf("labels rejected by Hetzner's rules: %v", err)
	}
}

// TestUp_AdoptsItsOwnServer covers a create cut short after the server was
// made, by a forced exit that saved none of the IDs: the retry must pick up
// the server rather than fail on the duplicate name, and record its SSH key
// and firewall too, or 'rm' would leave them behind.
func TestUp_AdoptsItsOwnServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	labels := ownLabels(t, req)
	id := api.addServer("mybox", "running", labels)
	sshKey := api.addSSHKey("codebox-mybox", req.SSHPublicKey, labels)
	fwID := api.addFirewall("codebox-mybox", labels, nil)
	api.attach(fwID, id)

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	want := map[string]int64{KeyServerID: id, KeySSHKeyID: sshKey.ID, KeyFirewallID: fwID}
	for k, wantID := range want {
		if got := req.Box.ProviderData[k]; got != strconv.FormatInt(wantID, 10) {
			t.Errorf("%s = %q, want the existing %d", k, got, wantID)
		}
	}

	if n := len(api.requestsFor("POST /servers")); n != 0 {
		t.Errorf("created %d servers, want the existing one adopted", n)
	}
}

// TestUp_RefusesAForeignServer covers two machines with a box of the same
// name in one project: the second must not take over the first's server.
func TestUp_RefusesAForeignServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.addServer("mybox", "running", boxLabels("mybox", "someone-elses-key"))

	req := createRequest(t, "mybox")

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up adopted a server created for a different key pair")
	}

	if req.Box.ProviderData[KeyServerID] != "" {
		t.Error("the foreign server was recorded as this box's")
	}

	if api.sshKeyCount() != 0 || api.firewallCount() != 0 {
		t.Error("resources were created despite the name conflict")
	}
}

func TestUp_ReusesItsOwnSSHKeyByFingerprint(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	existing := api.addSSHKey("renamed-in-the-console", req.SSHPublicKey, nil)

	if err := p.Up(context.Background(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if got := req.Box.ProviderData[KeySSHKeyID]; got != strconv.FormatInt(existing.ID, 10) {
		t.Errorf("ssh_key_id = %q, want the existing key %d", got, existing.ID)
	}

	if api.sshKeyCount() != 1 {
		t.Errorf("SSH keys = %d, want the existing one reused", api.sshKeyCount())
	}
}

// TestUp_RefusesAnSSHKeyWithADifferentPublicKey covers a key named like the
// box but holding another public key. Reusing it would install a key this
// machine cannot log in with.
func TestUp_RefusesAnSSHKeyWithADifferentPublicKey(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.addSSHKey("codebox-mybox", testPublicKey(t), boxLabels("mybox", "other"))

	if err := p.Up(context.Background(), createRequest(t, "mybox")); err == nil {
		t.Fatal("Up reused an SSH key holding a different public key")
	}

	if api.serverCount() != 0 {
		t.Error("a server was created")
	}
}

func TestUp_RefusesAForeignFirewall(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	api.addFirewall("codebox-mybox", boxLabels("mybox", "other"), nil)

	if err := p.Up(context.Background(), createRequest(t, "mybox")); err == nil {
		t.Fatal("Up adopted a firewall created for a different key pair")
	}

	if n := len(api.requestsFor("POST /firewalls/{id}/actions/set_rules")); n != 0 {
		t.Error("the foreign firewall's rules were rewritten")
	}
}

// TestUp_RefusesAFirewallAttachedElsewhere guards against rewriting the rules
// of a firewall that protects a server belonging to something else.
func TestUp_RefusesAFirewallAttachedElsewhere(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	other := api.addServer("unrelated", "running", nil)
	fwID := api.addFirewall("codebox-mybox", ownLabels(t, req), nil)
	api.attach(fwID, other)

	if err := p.Up(context.Background(), req); err == nil {
		t.Fatal("Up rewrote a firewall attached to another server")
	}
}

// TestDelete_LeavesAFirewallSharedWithAnotherServer ensures deleting a box
// never detaches its firewall from a server that is not the box's own.
func TestDelete_LeavesAFirewallSharedWithAnotherServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	other := api.addServer("unrelated", "running", nil)
	fwID := api.addFirewall("codebox-mybox", boxLabels("mybox", ""), nil)
	api.attach(fwID, other)

	req := provider.Request{Box: &state.Box{
		Name:         "mybox",
		ProviderData: map[string]string{KeyFirewallID: strconv.FormatInt(fwID, 10)},
	}}

	if err := p.Delete(context.Background(), req); err == nil {
		t.Fatal("Delete succeeded while the firewall protects another server")
	}

	fw, ok := api.firewall(fwID)
	if !ok || len(fw.AppliedTo) != 1 {
		t.Errorf("firewall present=%v applied_to=%v, want it left attached to the other server", ok, fw.AppliedTo)
	}
}

// TestFirewallOps_IgnoreAFirewallFoundOnlyByName ensures break-glass changes
// act only on the firewall recorded for the box, never on another machine's
// firewall that happens to share the name. Nor does a revoke create a
// firewall for a box without one, which would start denying traffic the
// caller did not ask to change.
func TestFirewallOps_IgnoreAFirewallFoundOnlyByName(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	rule := schema.FirewallRule{
		Direction: "in", Protocol: "tcp", Port: hcloud.Ptr("2222"), SourceIPs: []string{"198.51.100.0/24"},
		Description: hcloud.Ptr(sshRuleDescription),
	}
	api.addFirewall("codebox-mybox", boxLabels("mybox", "other"), []schema.FirewallRule{rule})

	req := provider.Request{Box: &state.Box{Name: "mybox", ProviderData: map[string]string{}}}

	// The box has no firewall of its own, and must not report another's.
	rules, err := p.ListSSHRules(context.Background(), req)
	if !errors.Is(err, provider.ErrNoFirewall) || len(rules) != 0 {
		t.Errorf("ListSSHRules = (%v, %v), want ErrNoFirewall and no rules", rules, err)
	}

	removed, err := p.RevokeSSH(context.Background(), req, "198.51.100.0/24")
	if err != nil || removed {
		t.Fatalf("RevokeSSH = (%v, %v), want nothing removed", removed, err)
	}

	if n := len(api.requestsFor("POST /firewalls/{id}/actions/set_rules")); n != 0 {
		t.Error("RevokeSSH rewrote another box's firewall")
	}

	if n := api.firewallCount(); n != 1 {
		t.Errorf("firewalls = %d after RevokeSSH, want only the other box's", n)
	}
}

// TestFirewallOps_RefuseARecordedFirewallOfAnotherBox covers a recorded
// firewall ID that now names a firewall labelled for a different box.
func TestFirewallOps_RefuseARecordedFirewallOfAnotherBox(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	fwID := api.addFirewall("codebox-other", boxLabels("other", ""), nil)
	req := provider.Request{Box: &state.Box{
		Name:         "mybox",
		ProviderData: map[string]string{KeyFirewallID: strconv.FormatInt(fwID, 10)},
	}}

	if _, err := p.AllowSSH(context.Background(), req, "203.0.113.7"); err == nil {
		t.Fatal("AllowSSH used a firewall labelled for another box")
	}

	if n := len(api.requestsFor("POST /firewalls/{id}/actions/set_rules")); n != 0 {
		t.Error("AllowSSH rewrote another box's firewall")
	}
}

// TestDelete_FindsAnUnrecordedServer covers a create cut short by a forced
// exit, which saves none of the IDs: Delete must still delete the VM, its
// firewall, which is attached to it, and its SSH key. Left behind, the key
// and firewall would block creating a box of the same name again.
func TestDelete_FindsAnUnrecordedServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	labels := ownLabels(t, req)

	serverID := api.addServer("mybox", "running", labels)
	api.addSSHKey("codebox-mybox", req.SSHPublicKey, labels)
	fwID := api.addFirewall("codebox-mybox", labels, nil)
	api.attach(fwID, serverID)

	if err := p.Delete(context.Background(), provider.Request{Box: req.Box, SSHPublicKey: req.SSHPublicKey}); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if api.serverCount() != 0 || api.sshKeyCount() != 0 || api.firewallCount() != 0 {
		t.Errorf("servers=%d keys=%d firewalls=%d after Delete, want none of the box's left",
			api.serverCount(), api.sshKeyCount(), api.firewallCount())
	}
}

// TestDelete_FindsAnUnrecordedKeyAndFirewall covers a create cut short before
// the server was made. An SSH key holding the box's public key is the box's
// even if it was uploaded by hand without labels.
func TestDelete_FindsAnUnrecordedKeyAndFirewall(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	api.addSSHKey("uploaded-by-hand", req.SSHPublicKey, nil)
	api.addFirewall("codebox-mybox", ownLabels(t, req), nil)

	if err := p.Delete(context.Background(), provider.Request{Box: req.Box, SSHPublicKey: req.SSHPublicKey}); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if api.sshKeyCount() != 0 || api.firewallCount() != 0 {
		t.Errorf("keys=%d firewalls=%d after Delete, want 0", api.sshKeyCount(), api.firewallCount())
	}
}

// TestDelete_LeavesAnotherBoxsServer ensures the lookup by name never takes a
// same-named server or firewall created for another key pair, nor an SSH key
// labelled for another box.
func TestDelete_LeavesAnotherBoxsServer(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")
	other := api.addServer("mybox", "running", boxLabels("mybox", "another-key"))
	api.addFirewall("codebox-mybox", boxLabels("mybox", "another-key"), nil)
	api.addSSHKey("codebox-other", req.SSHPublicKey, boxLabels("other", "another-key"))

	if err := p.Delete(context.Background(), provider.Request{Box: req.Box, SSHPublicKey: req.SSHPublicKey}); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if api.server(other).ID == 0 {
		t.Error("another box's server was deleted")
	}

	if api.firewallCount() != 1 || api.sshKeyCount() != 1 {
		t.Errorf("firewalls=%d keys=%d after Delete, want another box's left alone",
			api.firewallCount(), api.sshKeyCount())
	}
}

// TestUnreadableKeyBlocksNothing covers a corrupt .pub file: it must fail
// neither an allow nor 'rm'. An unknown key just means nothing is labelled or
// adopted by name.
func TestUnreadableKeyBlocksNothing(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	id := api.addServer("mybox", "running", nil)
	req := existingBox(id)
	req.SSHPublicKey = "not a key"

	if _, err := p.AllowSSH(context.Background(), req, "203.0.113.7"); err != nil {
		t.Fatalf("AllowSSH: %v", err)
	}

	unrecorded := provider.Request{
		Box:          &state.Box{Name: "other", ProviderData: map[string]string{}},
		SSHPublicKey: "not a key",
	}
	otherID := api.addServer("other", "running", boxLabels("other", "some-key"))

	if err := p.Delete(context.Background(), unrecorded); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if api.server(otherID).ID == 0 {
		t.Error("a server was adopted and deleted without a key to prove it the box's")
	}
}
