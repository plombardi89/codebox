package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// KeyID derives a short identifier for a box's SSH key pair, for marking the
// cloud resources created for that box.
//
// Box names are only unique per data directory, so two machines can each own
// a box called "dev" in the same cloud account. The key pair is unique to one
// box, which makes it the identity that tells their resources apart. The value
// is a truncated SHA-256 of the public key: short enough for any provider's
// label or tag limits, and revealing nothing useful about the key.
func KeyID(publicKey string) (string, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return "", fmt.Errorf("parsing the box's public key: %w", err)
	}

	sum := sha256.Sum256(pub.Marshal())

	return hex.EncodeToString(sum[:8]), nil
}
