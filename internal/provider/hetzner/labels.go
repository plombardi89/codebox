package hetzner

import (
	"fmt"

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
