package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// keyIDBytes is how many bytes of the public key's hash a key ID keeps.
const keyIDBytes = 8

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

	return hex.EncodeToString(sum[:keyIDBytes]), nil
}

// ErrNoKeyID is returned for a request that does not identify the box's key
// pair, without which a provider cannot tell the box's resources from those
// of another box of the same name.
var ErrNoKeyID = errors.New("the request does not identify the box's key pair")

// RequireKeyID returns req's key ID, or an error wrapping ErrNoKeyID if it
// carries none that KeyID could have derived. A provider calls it before it
// acts on any of a box's resources.
func RequireKeyID(req Request) (string, error) {
	raw, err := hex.DecodeString(req.KeyID)
	if err != nil || len(raw) != keyIDBytes || hex.EncodeToString(raw) != req.KeyID {
		name := ""
		if req.Box != nil {
			name = req.Box.Name
		}

		return "", fmt.Errorf("box %q: key ID %q: %w", name, req.KeyID, ErrNoKeyID)
	}

	return req.KeyID, nil
}
