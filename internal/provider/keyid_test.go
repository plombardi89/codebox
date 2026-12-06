package provider_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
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

func TestRequireKeyID(t *testing.T) {
	t.Parallel()

	id, err := provider.KeyID(newPublicKey(t))
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	box := &state.Box{Name: "mybox"}

	if got, err := provider.RequireKeyID(provider.Request{Box: box, KeyID: id}); err != nil || got != id {
		t.Errorf("RequireKeyID(%q) = (%q, %v), want it accepted", id, got, err)
	}

	// Anything KeyID could not have derived is refused: a request without
	// one, and one carrying something else, such as the public key itself.
	for _, bad := range []string{"", "not-a-key-id", id[:len(id)-2], id + "00", strings.ToUpper(id), newPublicKey(t)} {
		if _, err := provider.RequireKeyID(provider.Request{Box: box, KeyID: bad}); !errors.Is(err, provider.ErrNoKeyID) {
			t.Errorf("RequireKeyID(%q) = %v, want ErrNoKeyID", bad, err)
		}
	}

	if _, err := provider.RequireKeyID(provider.Request{}); !errors.Is(err, provider.ErrNoKeyID) {
		t.Errorf("RequireKeyID of an empty request = %v, want ErrNoKeyID", err)
	}
}
