package hetzner

import (
	"context"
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

	return provider.OwnerLabels(req.Box.Name, req.KeyID)
}

func TestBoxLabels_AreValidHetznerLabels(t *testing.T) {
	t.Parallel()

	key, err := provider.KeyID(testPublicKey(t))
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	labels := map[string]any{}
	for k, v := range provider.OwnerLabels("a-55-character-box-name-is-the-longest-codebox-accepts", key) {
		labels[k] = v
	}

	if ok, err := hcloud.ValidateResourceLabels(labels); !ok {
		t.Errorf("labels rejected by Hetzner's rules: %v", err)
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
	api.addSSHKey("codebox-mybox", testPublicKey(t), provider.OwnerLabels("mybox", "other"))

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
	api.addFirewall("codebox-mybox", provider.OwnerLabels("mybox", "other"), nil)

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
	fwID := api.addFirewall("codebox-mybox", provider.OwnerLabels("mybox", testBoxKeyID), nil)
	api.attach(fwID, other)

	req := provider.Request{Box: &state.Box{
		Name:         "mybox",
		ProviderData: map[string]string{KeyFirewallID: strconv.FormatInt(fwID, 10)},
	}, KeyID: testBoxKeyID}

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
	api.addFirewall("codebox-mybox", provider.OwnerLabels("mybox", "0123456789abcdef"), []schema.FirewallRule{rule})

	req := existingBox(api.addServer("mybox", "running", provider.OwnerLabels("mybox", testBoxKeyID)))

	// The box has no firewall of its own, and must not report another's.
	if fw, err := provider.ListSSHRules(context.Background(), p, req); err != nil ||
		fw.Attachment != provider.FirewallMissing || len(fw.Sources) != 0 {
		t.Errorf("ListSSHRules = (%+v, %v), want the box's firewall missing", fw, err)
	}

	removed, err := provider.RevokeSSH(context.Background(), p, req, "198.51.100.0/24")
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

// TestDelete_FindsAnUnrecordedKeyAndFirewall covers a create cut short before
// the server was made. The firewall labelled as the box's is deleted. An SSH
// key uploaded by hand is not, though it holds the box's public key: codebox
// reuses such a key, but did not create it, and someone may rely on it.
func TestDelete_FindsAnUnrecordedKeyAndFirewall(t *testing.T) {
	t.Parallel()

	p, api := newTestProvider(t)
	req := createRequest(t, "mybox")

	api.addSSHKey("uploaded-by-hand", req.SSHPublicKey, nil)
	api.addFirewall("codebox-mybox", ownLabels(t, req), nil)

	if err := p.Delete(context.Background(), provider.Request{Box: req.Box, SSHPublicKey: req.SSHPublicKey, KeyID: req.KeyID}); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if api.sshKeyCount() != 1 || api.firewallCount() != 0 {
		t.Errorf("keys=%d firewalls=%d after Delete, want the key uploaded by hand kept and no firewall",
			api.sshKeyCount(), api.firewallCount())
	}
}

// TestDelete_KeepsAReusedSSHKey covers a box created with a public key that a
// key uploaded by hand already held: the box used that key, and records it,
// but Delete leaves it, since codebox did not create it. One codebox did
// create, labelled as the box's, it deletes.
func TestDelete_KeepsAReusedSSHKey(t *testing.T) {
	t.Parallel()

	for name, labelled := range map[string]bool{"uploaded by hand": false, "created by codebox": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, api := newTestProvider(t)
			req := createRequest(t, "mybox")

			if !labelled {
				api.addSSHKey("uploaded-by-hand", req.SSHPublicKey, nil)
			}

			if err := p.Up(context.Background(), req); err != nil {
				t.Fatalf("Up: %v", err)
			}

			if req.Box.ProviderData[KeySSHKeyID] == "" {
				t.Fatal("the key the box uses was not recorded")
			}

			if err := p.Delete(context.Background(), req); err != nil {
				t.Fatalf("Delete: %v", err)
			}

			if kept := api.sshKeyCount() == 1; kept == labelled {
				t.Errorf("SSH keys after Delete = %d, want the key kept only if it was uploaded by hand",
					api.sshKeyCount())
			}

			if _, ok := req.Box.ProviderData[KeySSHKeyID]; ok {
				t.Error("the record of the key was kept")
			}
		})
	}
}
