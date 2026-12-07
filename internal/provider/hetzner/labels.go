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

// usableSSHKey reports whether the SSH key the box's state records may be
// the box's: labelled as created for it, or carrying no labels at all, as a
// key uploaded by hand that held the box's public key and was reused for it.
// Only the former is the box's to delete (see provider.OwnedBy).
func usableSSHKey(labels map[string]string, box, key string) bool {
	if labels[provider.LabelBox] == "" && labels[provider.LabelKey] == "" {
		return true
	}

	return provider.OwnedBy(labels, box, key)
}
