package hetzner

import (
	"fmt"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"golang.org/x/crypto/ssh"
)

// Labels codebox applies to every resource it creates in a Hetzner project.
const (
	labelManaged = "codebox"
	labelBox     = "codebox-box"
	labelKey     = "codebox-key"
)

// md5Fingerprint returns the fingerprint format Hetzner reports for SSH keys.
func md5Fingerprint(publicKey string) (string, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return "", fmt.Errorf("parsing the box's public key: %w", err)
	}

	return ssh.FingerprintLegacyMD5(pub), nil
}

// boxLabels returns the labels for a box's resources. key may be empty when
// the box's public key is not known to the caller.
func boxLabels(box, key string) map[string]string {
	labels := map[string]string{labelManaged: "true", labelBox: box}
	if key != "" {
		labels[labelKey] = key
	}

	return labels
}

// ownedByID reports whether a resource found through a recorded ID still
// belongs to the box. The ID came from this box's own state, so a matching
// box label is enough; the key label is compared only when both sides have it.
func ownedByID(labels map[string]string, box, key string) bool {
	if labels[labelBox] != box {
		return false
	}

	return key == "" || labels[labelKey] == "" || labels[labelKey] == key
}

// ownedByName reports whether a resource found only by name was created for
// this box. A name alone proves nothing -- another machine may have a box of
// the same name -- so the key label must match.
func ownedByName(labels map[string]string, box, key string) bool {
	return key != "" && labels[labelBox] == box && labels[labelKey] == key
}

// ownedByFingerprint reports whether an SSH key found by the fingerprint of
// the box's public key belongs to the box. Holding the box's public key
// proves it for a key uploaded by hand, without labels; a labelled key must
// be labelled for this box.
func ownedByFingerprint(labels map[string]string, box, key string) bool {
	if labels[labelBox] == "" && labels[labelKey] == "" {
		return true
	}

	return ownedByName(labels, box, key)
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
