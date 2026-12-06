package provider_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/provider"
)

func newPublicKey(t *testing.T) string {
	t.Helper()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("converting key: %v", err)
	}

	return string(ssh.MarshalAuthorizedKey(sshPub))
}

func TestKeyID(t *testing.T) {
	t.Parallel()

	a, b := newPublicKey(t), newPublicKey(t)

	idA, err := provider.KeyID(a)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	if len(idA) != 16 {
		t.Errorf("KeyID = %q, want 16 hex characters", idA)
	}

	// The comment is not part of the key's identity.
	if again, _ := provider.KeyID(a[:len(a)-1] + " a-comment\n"); again != idA {
		t.Errorf("KeyID changed with the comment: %q != %q", again, idA)
	}

	if idB, _ := provider.KeyID(b); idB == idA {
		t.Error("two different keys have the same ID")
	}

	if _, err := provider.KeyID("not a key"); err == nil {
		t.Error("KeyID accepted a malformed key")
	}
}
