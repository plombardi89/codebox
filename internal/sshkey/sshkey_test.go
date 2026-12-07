package sshkey_test

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/plombardi89/codebox/internal/sshkey"
)

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestGenerate(t *testing.T) {
	dir := t.TempDir()

	if err := sshkey.Generate(dir, discardLogger()); err != nil {
		t.Fatalf("Generate() returned error: %v", err)
	}

	// Verify private key file exists with mode 0600.
	privPath := filepath.Join(dir, "id_ed25519")

	privInfo, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("private key file not found: %v", err)
	}

	if mode := privInfo.Mode().Perm(); mode != 0o600 {
		t.Errorf("private key mode = %04o, want 0600", mode)
	}

	// Verify public key file exists with mode 0644.
	pubPath := filepath.Join(dir, "id_ed25519.pub")

	pubInfo, err := os.Stat(pubPath)
	if err != nil {
		t.Fatalf("public key file not found: %v", err)
	}

	if mode := pubInfo.Mode().Perm(); mode != 0o644 {
		t.Errorf("public key mode = %04o, want 0644", mode)
	}
}

func TestGenerate_IdempotentWhenKeysExist(t *testing.T) {
	dir := t.TempDir()

	if err := sshkey.Generate(dir, discardLogger()); err != nil {
		t.Fatalf("first Generate() returned error: %v", err)
	}

	// Read the original keys to verify they are not overwritten.
	origPriv, err := os.ReadFile(sshkey.PrivateKeyPath(dir))
	if err != nil {
		t.Fatalf("reading private key: %v", err)
	}

	origPub, err := os.ReadFile(sshkey.PublicKeyPath(dir))
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	// Second call should succeed without error.
	if err := sshkey.Generate(dir, discardLogger()); err != nil {
		t.Fatalf("second Generate() returned error: %v", err)
	}

	// Keys should be unchanged.
	newPriv, err := os.ReadFile(sshkey.PrivateKeyPath(dir))
	if err != nil {
		t.Fatalf("reading private key after second Generate: %v", err)
	}

	newPub, err := os.ReadFile(sshkey.PublicKeyPath(dir))
	if err != nil {
		t.Fatalf("reading public key after second Generate: %v", err)
	}

	if string(origPriv) != string(newPriv) {
		t.Error("private key was overwritten by second Generate()")
	}

	if string(origPub) != string(newPub) {
		t.Error("public key was overwritten by second Generate()")
	}
}

func TestWriteKeyPair(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "does", "not", "exist")

	if err := sshkey.WriteKeyPair(dir, []byte("fake-priv"), []byte("fake-pub")); err != nil {
		t.Fatalf("WriteKeyPair() returned error: %v", err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("directory not created: %v", err)
	}

	if mode := info.Mode().Perm(); !info.IsDir() || mode != 0o700 {
		t.Errorf("directory mode = %v, want a directory with 0700", info.Mode())
	}

	for _, f := range []struct {
		path    string
		content string
		perm    os.FileMode
	}{
		{sshkey.PrivateKeyPath(dir), "fake-priv", 0o600},
		{sshkey.PublicKeyPath(dir), "fake-pub", 0o644},
	} {
		info, err := os.Stat(f.path)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}

		if mode := info.Mode().Perm(); mode != f.perm {
			t.Errorf("%s mode = %04o, want %04o", f.path, mode, f.perm)
		}

		got, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatalf("reading %s: %v", f.path, err)
		}

		if string(got) != f.content {
			t.Errorf("%s = %q, want %q", f.path, got, f.content)
		}
	}
}

// TestGenerate_MissingPublicKeyDoesNotDestroyPrivateKey is the regression test
// for a permanent SSH lockout. Generate previously skipped work only when BOTH
// files existed, so a missing public key caused a brand-new pair to be
// generated and the private key to be overwritten. The running VM still
// trusted the old public key, leaving the box unreachable forever.
func TestGenerate_MissingPublicKeyDoesNotDestroyPrivateKey(t *testing.T) {
	sshDir := t.TempDir()
	log := slog.New(slog.DiscardHandler)

	if err := sshkey.Generate(sshDir, log); err != nil {
		t.Fatalf("initial Generate: %v", err)
	}

	privPath := sshkey.PrivateKeyPath(sshDir)

	originalPriv, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("reading private key: %v", err)
	}

	originalPub, err := sshkey.ReadPublicKey(sshDir)
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	// Simulate the partial state: public key gone, private key intact.
	if err := os.Remove(sshkey.PublicKeyPath(sshDir)); err != nil {
		t.Fatalf("removing public key: %v", err)
	}

	if err := sshkey.Generate(sshDir, log); err != nil {
		t.Fatalf("Generate after losing public key: %v", err)
	}

	currentPriv, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("reading private key after Generate: %v", err)
	}

	if !bytes.Equal(originalPriv, currentPriv) {
		t.Fatal("private key was overwritten; the box is now permanently unreachable")
	}

	// The restored public key must match the surviving private key.
	restoredPub, err := sshkey.ReadPublicKey(sshDir)
	if err != nil {
		t.Fatalf("reading restored public key: %v", err)
	}

	if restoredPub != originalPub {
		t.Errorf("restored public key does not match the private key:\ngot  %s\nwant %s", restoredPub, originalPub)
	}
}

// TestGenerate_MissingPrivateKeyRegenerates covers the opposite partial state.
// Without the private key the box is already unreachable, so generating a
// fresh pair is correct.
func TestGenerate_MissingPrivateKeyRegenerates(t *testing.T) {
	sshDir := t.TempDir()
	log := slog.New(slog.DiscardHandler)

	if err := sshkey.Generate(sshDir, log); err != nil {
		t.Fatalf("initial Generate: %v", err)
	}

	originalPub, err := sshkey.ReadPublicKey(sshDir)
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	if err := os.Remove(sshkey.PrivateKeyPath(sshDir)); err != nil {
		t.Fatalf("removing private key: %v", err)
	}

	if err := sshkey.Generate(sshDir, log); err != nil {
		t.Fatalf("Generate after losing private key: %v", err)
	}

	newPub, err := sshkey.ReadPublicKey(sshDir)
	if err != nil {
		t.Fatalf("reading new public key: %v", err)
	}

	if newPub == originalPub {
		t.Error("expected a freshly generated key pair, got the original public key")
	}

	if _, err := os.Stat(sshkey.PrivateKeyPath(sshDir)); err != nil {
		t.Errorf("private key was not regenerated: %v", err)
	}
}

// TestWriteKeyPair_RefusesToReplaceAPrivateKey guards against discovery or
// any other caller silently replacing a box's key: the VM trusting the old
// one would be unreachable, permanently on a provider without key escrow.
func TestWriteKeyPair_RefusesToReplaceAPrivateKey(t *testing.T) {
	sshDir := t.TempDir()
	privPath := sshkey.PrivateKeyPath(sshDir)

	if err := os.WriteFile(privPath, []byte("old-key"), 0o600); err != nil {
		t.Fatalf("seeding key: %v", err)
	}

	err := sshkey.WriteKeyPair(sshDir, []byte("new-key"), []byte("new-pub"))
	if !errors.Is(err, sshkey.ErrKeyExists) {
		t.Fatalf("WriteKeyPair error = %v, want ErrKeyExists", err)
	}

	got, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("reading key: %v", err)
	}

	if string(got) != "old-key" {
		t.Errorf("private key = %q, want it left untouched", got)
	}
}

// TestWriteKeyPair_SameKeyTightensPermissions covers rewriting an identical
// key: os.WriteFile ignores its perm argument for an existing file, so a key
// stored 0644 used to stay 0644 and OpenSSH would refuse to use it.
func TestWriteKeyPair_SameKeyTightensPermissions(t *testing.T) {
	sshDir := t.TempDir()
	privPath := sshkey.PrivateKeyPath(sshDir)

	if err := os.WriteFile(privPath, []byte("the-key"), 0o644); err != nil {
		t.Fatalf("seeding loose-permission key: %v", err)
	}

	if err := sshkey.WriteKeyPair(sshDir, []byte("the-key"), []byte("the-pub")); err != nil {
		t.Fatalf("WriteKeyPair: %v", err)
	}

	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("private key perm = %04o, want 0600", perm)
	}
}
