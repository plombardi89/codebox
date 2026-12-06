package sshkey_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/sshkey"
	"golang.org/x/crypto/ssh"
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

	// Parse the public key and verify type.
	pubData, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	parsed, _, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil {
		t.Fatalf("ParseAuthorizedKey() returned error: %v", err)
	}

	if keyType := parsed.Type(); keyType != "ssh-ed25519" {
		t.Errorf("public key type = %q, want %q", keyType, "ssh-ed25519")
	}

	// Parse the private key and verify it's ed25519.
	privData, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("reading private key: %v", err)
	}

	rawKey, err := ssh.ParseRawPrivateKey(privData)
	if err != nil {
		t.Fatalf("ParseRawPrivateKey() returned error: %v", err)
	}

	if _, ok := rawKey.(*ed25519.PrivateKey); !ok {
		t.Errorf("private key type = %T, want *ed25519.PrivateKey", rawKey)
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

func TestReadPublicKey(t *testing.T) {
	dir := t.TempDir()

	if err := sshkey.Generate(dir, discardLogger()); err != nil {
		t.Fatalf("Generate() returned error: %v", err)
	}

	pub, err := sshkey.ReadPublicKey(dir)
	if err != nil {
		t.Fatalf("ReadPublicKey() returned error: %v", err)
	}

	if pub == "" {
		t.Fatal("ReadPublicKey() returned empty string")
	}

	if !strings.HasPrefix(pub, "ssh-ed25519") {
		t.Errorf("ReadPublicKey() = %q, want prefix %q", pub, "ssh-ed25519")
	}
}

func TestPrivateKeyPath(t *testing.T) {
	dir := "/some/dir"
	got := sshkey.PrivateKeyPath(dir)

	want := filepath.Join(dir, "id_ed25519")
	if got != want {
		t.Errorf("PrivateKeyPath(%q) = %q, want %q", dir, got, want)
	}
}

func TestPublicKeyPath(t *testing.T) {
	dir := "/some/dir"
	got := sshkey.PublicKeyPath(dir)

	want := filepath.Join(dir, "id_ed25519.pub")
	if got != want {
		t.Errorf("PublicKeyPath(%q) = %q, want %q", dir, got, want)
	}
}

func TestDerivePublicKey(t *testing.T) {
	dir := t.TempDir()

	if err := sshkey.Generate(dir, discardLogger()); err != nil {
		t.Fatalf("Generate() returned error: %v", err)
	}

	privData, err := os.ReadFile(sshkey.PrivateKeyPath(dir))
	if err != nil {
		t.Fatalf("reading private key: %v", err)
	}

	pubData, err := sshkey.DerivePublicKey(privData)
	if err != nil {
		t.Fatalf("DerivePublicKey() returned error: %v", err)
	}

	// Derived public key should match the generated public key.
	origPub, err := os.ReadFile(sshkey.PublicKeyPath(dir))
	if err != nil {
		t.Fatalf("reading original public key: %v", err)
	}

	if string(pubData) != string(origPub) {
		t.Errorf("DerivePublicKey() = %q, want %q", string(pubData), string(origPub))
	}
}

func TestDerivePublicKey_InvalidInput(t *testing.T) {
	_, err := sshkey.DerivePublicKey([]byte("not a valid key"))
	if err == nil {
		t.Fatal("DerivePublicKey() should return error for invalid input")
	}
}

func TestWriteKeyPair(t *testing.T) {
	// Generate a key pair first to get valid key material.
	genDir := t.TempDir()
	if err := sshkey.Generate(genDir, discardLogger()); err != nil {
		t.Fatalf("Generate() returned error: %v", err)
	}

	privData, err := os.ReadFile(sshkey.PrivateKeyPath(genDir))
	if err != nil {
		t.Fatalf("reading private key: %v", err)
	}

	pubData, err := os.ReadFile(sshkey.PublicKeyPath(genDir))
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	// Write keys to a new directory.
	writeDir := filepath.Join(t.TempDir(), "nested", "ssh")
	if err := sshkey.WriteKeyPair(writeDir, privData, pubData); err != nil {
		t.Fatalf("WriteKeyPair() returned error: %v", err)
	}

	// Verify private key was written with correct permissions.
	privInfo, err := os.Stat(sshkey.PrivateKeyPath(writeDir))
	if err != nil {
		t.Fatalf("private key not found: %v", err)
	}

	if mode := privInfo.Mode().Perm(); mode != 0o600 {
		t.Errorf("private key mode = %04o, want 0600", mode)
	}

	// Verify public key was written with correct permissions.
	pubInfo, err := os.Stat(sshkey.PublicKeyPath(writeDir))
	if err != nil {
		t.Fatalf("public key not found: %v", err)
	}

	if mode := pubInfo.Mode().Perm(); mode != 0o644 {
		t.Errorf("public key mode = %04o, want 0644", mode)
	}

	// Verify content matches.
	writtenPriv, err := os.ReadFile(sshkey.PrivateKeyPath(writeDir))
	if err != nil {
		t.Fatalf("reading written private key: %v", err)
	}

	if string(writtenPriv) != string(privData) {
		t.Error("written private key content does not match original")
	}

	writtenPub, err := os.ReadFile(sshkey.PublicKeyPath(writeDir))
	if err != nil {
		t.Fatalf("reading written public key: %v", err)
	}

	if string(writtenPub) != string(pubData) {
		t.Error("written public key content does not match original")
	}
}

func TestWriteKeyPair_CreatesDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "does", "not", "exist")

	// Should create nested directories.
	if err := sshkey.WriteKeyPair(dir, []byte("fake-priv"), []byte("fake-pub")); err != nil {
		t.Fatalf("WriteKeyPair() returned error: %v", err)
	}

	// Verify directory was created with correct permissions.
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("directory not created: %v", err)
	}

	if !info.IsDir() {
		t.Error("expected directory to be created")
	}

	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Errorf("directory mode = %04o, want 0700", mode)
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

// TestGenerate_IsDeterministicAcrossRuns ensures repeated invocations are a
// true no-op once a complete pair exists.
func TestGenerate_IsDeterministicAcrossRuns(t *testing.T) {
	sshDir := t.TempDir()
	log := slog.New(slog.DiscardHandler)

	if err := sshkey.Generate(sshDir, log); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	first, err := os.ReadFile(sshkey.PrivateKeyPath(sshDir))
	if err != nil {
		t.Fatalf("reading key: %v", err)
	}

	for range 3 {
		if err := sshkey.Generate(sshDir, log); err != nil {
			t.Fatalf("repeat Generate: %v", err)
		}
	}

	second, err := os.ReadFile(sshkey.PrivateKeyPath(sshDir))
	if err != nil {
		t.Fatalf("reading key: %v", err)
	}

	if !bytes.Equal(first, second) {
		t.Error("repeated Generate calls changed the private key")
	}
}
