package hetzner

import (
	"fmt"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/provider"
)

// md5Fingerprint returns the fingerprint format Hetzner reports for SSH keys.
func md5Fingerprint(publicKey string) (string, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return "", fmt.Errorf("parsing the box's public key: %w", err)
	}

	return ssh.FingerprintLegacyMD5(pub), nil
}

// ownedByID reports whether a resource found through a recorded ID still
// belongs to the box. The ID came from this box's own state, so a matching
// box label is enough; the key label is compared only when the resource has
// one.
func ownedByID(labels map[string]string, box, key string) bool {
	if labels[provider.LabelBox] != box {
		return false
	}

	return labels[provider.LabelKey] == "" || labels[provider.LabelKey] == key
}

// ownedByFingerprint reports whether an SSH key found by the fingerprint of
// the box's public key belongs to the box. Holding the box's public key
// proves it for a key uploaded by hand, without labels; a labelled key must
// be labelled for this box.
func ownedByFingerprint(labels map[string]string, box, key string) bool {
	if labels[provider.LabelBox] == "" && labels[provider.LabelKey] == "" {
		return true
	}

	return provider.OwnedBy(labels, box, key)
}

// appliedToOtherServer reports whether a firewall is attached to any server
// other than serverID. A serverID of 0 means the box has no server, so any
// attachment belongs to someone else.
func appliedToOtherServer(fw *hcloud.Firewall, serverID int64) bool {
	for _, applied := range fw.AppliedTo {
		if applied.Server != nil && applied.Server.ID != serverID {
			return true
		}
	}

	return false
}
