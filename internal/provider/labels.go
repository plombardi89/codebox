package provider

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/boxname"
)

// The labels that mark a cloud resource as created by codebox for a box, and
// record what the box was created with. Each provider applies them in its own
// form -- Hetzner and podman as labels, Azure as tags -- under these keys.
//
// A box has no record but these: every resource codebox creates for it
// carries all of them, so that whatever survives of the box -- a create cut
// short, a rebuild after its VM was destroyed -- says what it is, and what
// it was created with.
const (
	// LabelManaged is "true" on every resource codebox creates.
	LabelManaged = "codebox-managed"

	// LabelBox is the name of the box the resource was created for.
	LabelBox = "codebox-box"

	// LabelProvider identifies the instance used to create the resource.
	LabelProvider  = "codebox-provider"
	LabelTailnet   = "codebox-tailnet"
	LabelDomain    = "codebox-tailnet-domain"
	LabelTailnetID = "codebox-tailnet-id"

	// LabelSchema identifies the ownership labels this version understands.
	LabelSchema = "codebox-schema"

	// LabelProfile is the profile the box was created with, when it was
	// created with one.
	LabelProfile = "codebox-profile"
)

// Schema is LabelSchema's value on the resources this codebox creates.
const Schema = "3"

// Network records where the box joined. Name is a local alias; the domain
// and (when available) Tailscale's stable ID identify the actual network.
type Network struct {
	Name, Domain, ID string
}

var stableID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,61}[a-zA-Z0-9]$`)

func (n Network) Valid() bool {
	return n == (Network{}) || (ValidDomain(n.Domain) && (n.Name == "" || ValidInstanceName(n.Name)) && (n.ID == "" || stableID.MatchString(n.ID)))
}

func NetworkOf(labels map[string]string) Network {
	return Network{Name: labels[LabelTailnet], Domain: labels[LabelDomain], ID: labels[LabelTailnetID]}
}

func (b *Box) Labels(settings map[string]string) map[string]string {
	labels := Labels(b.Name, b.Profile, b.InstanceName(), settings)
	if b.Network.Name != "" {
		labels[LabelTailnet] = b.Network.Name
	}

	if b.Network.Domain != "" {
		labels[LabelDomain] = b.Network.Domain
	}

	if b.Network.ID != "" {
		labels[LabelTailnetID] = b.Network.ID
	}

	return labels
}

// InstanceName is the label to use on new resources, including on rebuild.
func (b *Box) InstanceName() string {
	if b.Instance != "" {
		return b.Instance
	}

	return b.Provider
}

// Labels returns the labels a resource of the box called name, created with
// profile ("" for none) and settings, the provider's own labels of what the
// box was created with, carries.
//
// Every value is a name, as label rules take: box names are short DNS
// labels, profile names letters, digits, '.', '_' and '-', starting and
// ending with a letter or digit, and settings a provider's names for server
// types, sizes and regions.
func Labels(name, profile, instance string, settings map[string]string) map[string]string {
	labels := map[string]string{LabelManaged: "true", LabelBox: name, LabelSchema: Schema, LabelProvider: instance}

	if profile != "" {
		labels[LabelProfile] = profile
	}

	for k, v := range settings {
		if v != "" {
			labels[k] = v
		}
	}

	return labels
}

// OwnedBy reports whether labels mark a resource as created by this codebox
// for the box called name.
func OwnedBy(labels map[string]string, name string) bool {
	return labels[LabelManaged] == "true" && labels[LabelBox] == name && labels[LabelSchema] == Schema && ValidInstanceName(labels[LabelProvider]) && NetworkOf(labels).Valid()
}

// Unrecognized reports a claim to this name without valid ownership labels.
func Unrecognized(labels map[string]string, name string) bool {
	return labels[LabelManaged] == "true" && labels[LabelBox] == name && !OwnedBy(labels, name)
}

// BoxOf returns the name of the box labels mark a resource as created for,
// by this codebox or an earlier one, and whether they do.
func BoxOf(labels map[string]string) (string, bool) {
	name := labels[LabelBox]
	if labels[LabelManaged] != "true" || boxname.Validate(name) != nil {
		return "", false
	}

	return name, true
}

// ThrowawayKey returns the public half of a key pair whose private half is
// thrown away, in authorized_keys format.
//
// A cloud that sets a root password on a VM created without a key, or will
// not create one without, is given it. Nothing logs in to a box with a key:
// it is reached with Tailscale SSH, and its sshd is off.
func ThrowawayKey(name string) (string, error) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generating a key: %w", err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("encoding a key: %w", err)
	}

	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + boxname.HostPrefix + name, nil
}
