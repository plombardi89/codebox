package hetzner

import (
	"crypto/sha256"
	"encoding/hex"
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

// keyLabel derives a label value identifying the box's SSH key pair.
//
// Box names are only unique per data directory, so two machines can each own
// a box called "dev" in the same project. The key pair is unique to one box
// directory, which makes it the identity that tells their resources apart.
// The value is a truncated SHA-256 so it fits Hetzner's 63-character label
// limit and reveals nothing useful about the key.
func keyLabel(publicKey string) (string, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return "", fmt.Errorf("parsing the box's public key: %w", err)
	}

	sum := sha256.Sum256(pub.Marshal())

	return hex.EncodeToString(sum[:8]), nil
}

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
