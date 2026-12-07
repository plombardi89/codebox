// Package sshkey generates and manages per-codebox ed25519 SSH key pairs.
package sshkey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/atomicfile"
)

const (
	privateKeyFile = "id_ed25519"
	publicKeyFile  = "id_ed25519.pub"

	// privateKeyPerm is owner-read/write only; OpenSSH refuses to use a key
	// with looser permissions.
	privateKeyPerm = 0o600
	// publicKeyPerm is deliberately world-readable: the public key is not
	// secret and is copied into remote authorized_keys files.
	publicKeyPerm = 0o644
)

// Generate ensures sshDir contains a usable ed25519 key pair.
//
// The private key is the irreplaceable half of the pair: a running VM has
// already installed the matching public key in its authorized_keys file. An
// existing private key is therefore never overwritten. If only the public key
// is missing it is rederived from the private key, because regenerating the
// pair would discard the only credential that can reach the box.
func Generate(sshDir string, log *slog.Logger) error {
	privPath := PrivateKeyPath(sshDir)
	pubPath := PublicKeyPath(sshDir)

	privExists, err := fileExists(privPath)
	if err != nil {
		return fmt.Errorf("sshkey: stat %s: %w", privPath, err)
	}

	pubExists, err := fileExists(pubPath)
	if err != nil {
		return fmt.Errorf("sshkey: stat %s: %w", pubPath, err)
	}

	switch {
	case privExists && pubExists:
		log.Debug("keys already exist, skipping generation", "dir", sshDir)
		return nil

	case privExists && !pubExists:
		log.Warn("public key is missing; rederiving it from the existing private key", "dir", sshDir)
		return restorePublicKey(sshDir)

	case !privExists && pubExists:
		// The box is already unreachable without the private key, so a fresh
		// pair is the only option. Say so plainly: any VM still trusting the
		// orphaned public key will reject the new one.
		log.Warn("private key is missing; generating a new key pair, which an existing VM will not accept", "dir", sshDir)
	}

	log.Info("generating ed25519 key pair", "dir", sshDir)

	privBytes, pubBytes, err := generatePair()
	if err != nil {
		return err
	}

	return WriteKeyPair(sshDir, privBytes, pubBytes)
}

// generatePair creates an ed25519 key pair in OpenSSH wire formats.
func generatePair() (privatePEM, publicKey []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("sshkey: generate key: %w", err)
	}

	// The second argument is the key's free-form comment, not a passphrase.
	// Keys are stored unencrypted; their protection is file permissions.
	privPEM, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, nil, fmt.Errorf("sshkey: marshal private key: %w", err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("sshkey: marshal public key: %w", err)
	}

	return pem.EncodeToMemory(privPEM), ssh.MarshalAuthorizedKey(sshPub), nil
}

// restorePublicKey regenerates the public key file from the private key that
// is already on disk, leaving the private key untouched.
func restorePublicKey(sshDir string) error {
	privPath := PrivateKeyPath(sshDir)

	privBytes, err := readKeyFile(privPath)
	if err != nil {
		return fmt.Errorf("sshkey: read private key: %w", err)
	}

	pubBytes, err := DerivePublicKey(privBytes)
	if err != nil {
		return fmt.Errorf("sshkey: derive public key from %s: %w", privPath, err)
	}

	if err := atomicfile.Write(PublicKeyPath(sshDir), pubBytes, publicKeyPerm); err != nil {
		return fmt.Errorf("sshkey: write public key: %w", err)
	}

	return nil
}

// PrivateKeyPath returns the path to the private key inside sshDir.
func PrivateKeyPath(sshDir string) string {
	return filepath.Join(sshDir, privateKeyFile)
}

// PublicKeyPath returns the path to the public key inside sshDir.
func PublicKeyPath(sshDir string) string {
	return filepath.Join(sshDir, publicKeyFile)
}

// ReadPublicKey reads and returns the public key file content as a
// string with trailing whitespace removed.
func ReadPublicKey(sshDir string) (string, error) {
	data, err := readKeyFile(PublicKeyPath(sshDir))
	if err != nil {
		return "", fmt.Errorf("sshkey: read public key: %w", err)
	}

	return strings.TrimRight(string(data), " \t\r\n"), nil
}

// readKeyFile reads a key from a path derived from the data directory and a
// validated box name.
func readKeyFile(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec // G304: key paths are built from the data dir and a validated box name.
}

// DerivePublicKey parses an OpenSSH PEM private key and returns the
// corresponding public key in authorized_keys format.
func DerivePublicKey(privateKeyPEM []byte) ([]byte, error) {
	signer, err := ssh.ParsePrivateKey(privateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("sshkey: parse private key: %w", err)
	}

	return ssh.MarshalAuthorizedKey(signer.PublicKey()), nil
}

// ErrKeyExists is returned by WriteKeyPair when sshDir already holds a
// different private key.
var ErrKeyExists = errors.New("a different SSH private key already exists")

// WriteKeyPair writes an SSH key pair into sshDir, creating the directory
// (mode 0700) if needed. The private key is written with mode 0600 and the
// public key with mode 0644.
//
// An existing private key is never replaced by a different one: a VM that
// trusts it would then be unreachable from this machine, permanently on a
// provider that does not escrow keys. Writing the same key again is allowed,
// and reapplies the permissions.
//
// Both files are written atomically, so an interrupted call cannot leave a
// truncated key behind.
func WriteKeyPair(sshDir string, privateKeyPEM, publicKey []byte) error {
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return fmt.Errorf("sshkey: create directory %s: %w", sshDir, err)
	}

	privPath := PrivateKeyPath(sshDir)

	existing, err := readKeyFile(privPath)

	switch {
	case err == nil && !bytes.Equal(existing, privateKeyPEM):
		return fmt.Errorf("sshkey: %s: %w", privPath, ErrKeyExists)
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("sshkey: read %s: %w", privPath, err)
	}

	if err := atomicfile.Write(privPath, privateKeyPEM, privateKeyPerm); err != nil {
		return fmt.Errorf("sshkey: write private key: %w", err)
	}

	if err := atomicfile.Write(PublicKeyPath(sshDir), publicKey, publicKeyPerm); err != nil {
		return fmt.Errorf("sshkey: write public key: %w", err)
	}

	return nil
}

// fileExists returns true if the path exists, false if it does not,
// or an error for any other stat failure.
func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}

	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	return false, err
}
