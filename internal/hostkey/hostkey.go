// Package hostkey pins each box's SSH host key on first use, so that a
// connection to anything presenting another key is refused.
//
// A box's key is kept in a known_hosts file of its own, in its ssh directory,
// under an alias that does not depend on the address the box is reached at: a
// tailnet box may be renamed codebox-<name>-1 when it is rebuilt, an IP can
// change, and the break-glass path connects to the public IP. codebox's own
// connections check the key here; OpenSSH is pointed at the same file and
// alias with UserKnownHostsFile and HostKeyAlias, and checks it strictly, so
// codebox is the only writer of the file.
package hostkey

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/boxname"
)

const (
	fileName = "known_hosts"

	// filePerm keeps the file owner-only, as OpenSSH expects of a user's
	// known_hosts.
	filePerm = 0o600
)

// Path returns the path to the known_hosts file in a box's ssh directory.
func Path(sshDir string) string {
	return filepath.Join(sshDir, fileName)
}

// Alias returns the name a box's host key is pinned under, codebox-<name>,
// which is the box's SSH host alias.
func Alias(name string) string {
	return boxname.HostPrefix + name
}

// ErrMismatch reports that a box presented a host key other than the one
// pinned for it.
var ErrMismatch = errors.New("host key mismatch")

// MismatchError is the ErrMismatch for a particular box.
type MismatchError struct {
	// Name is the box's name and Path its known_hosts file.
	Name, Path string

	// Presented is the key the box presented.
	Presented ssh.PublicKey
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("codebox %q presented a different SSH host key (%s) from the one recorded for it in %s. "+
		"Either its VM was rebuilt outside codebox, or someone is intercepting the connection, so codebox does "+
		"not connect to it. If you trust the change, 'codebox up %s --recreate' rebuilds the box, destroying its "+
		"disk, and resets the key; or delete %s to accept the new key the next time the box is reached",
		e.Name, ssh.FingerprintSHA256(e.Presented), e.Path, e.Name, e.Path)
}

// Is makes a MismatchError match ErrMismatch.
func (e *MismatchError) Is(target error) bool {
	return target == ErrMismatch
}

// Verifier checks the host key a box presents against the one pinned for it.
//
// It accepts any key while none is pinned, and reports it with Unpinned, but
// writes nothing: pinning changes the box's local state, which happens under
// its lock, and a verifier is used where the lock is not held, or is held
// for something else.
type Verifier struct {
	sshDir, name string

	mu       sync.Mutex
	unpinned ssh.PublicKey
}

// NewVerifier returns a Verifier for the box name, whose ssh directory is
// sshDir.
func NewVerifier(sshDir, name string) *Verifier {
	return &Verifier{sshDir: sshDir, name: name}
}

// Check is an ssh.HostKeyCallback. It accepts key if it is the one pinned for
// the box, or if none is pinned yet, whatever address the box was reached at,
// and otherwise returns a MismatchError. The pinned key is read afresh on
// every call: another codebox command, run meanwhile, may have pinned one.
func (v *Verifier) Check(_ string, _ net.Addr, key ssh.PublicKey) error {
	pinned, err := check(Path(v.sshDir), v.name, key)
	if err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	v.unpinned = nil
	if !pinned {
		v.unpinned = key
	}

	return nil
}

// Unpinned returns the key the last Check accepted because no key was pinned,
// or nil.
func (v *Verifier) Unpinned() ssh.PublicKey {
	v.mu.Lock()
	defer v.mu.Unlock()

	return v.unpinned
}

// preferredAlgorithms is the order host key algorithms are asked for in when
// none is pinned: OpenSSH's, so that codebox and ssh pin the same one of the
// several keys a box has. SHA-1 RSA is left out, as both leave it out.
var preferredAlgorithms = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
}

// HostKeyAlgorithms returns the host key algorithms to ask the box for, in
// order of preference: first those of any key pinned for it, as OpenSSH
// does, so it presents a key that can be checked rather than another of its
// keys, which would be refused as a change.
//
// Only the order is decided here; Check decides what is accepted. A file that
// cannot be read leaves the order as it is with nothing pinned, and Check
// then refuses the key.
func (v *Verifier) HostKeyAlgorithms() []string {
	// The file is the box's own: every key in it is the box's, recorded
	// under its alias or, by an ssh an earlier codebox let write the file,
	// under its address.
	data, err := os.ReadFile(Path(v.sshDir)) //nolint:gosec // G304: path is built from the data dir and a validated box name.
	if err != nil {
		return slices.Clone(preferredAlgorithms)
	}

	var algos []string

	for len(data) > 0 {
		marker, _, key, _, rest, err := ssh.ParseKnownHosts(data)
		if err != nil {
			break
		}

		if marker == "" {
			algos = append(algos, algorithmsFor(key.Type())...)
		}

		data = rest
	}

	var ordered []string

	for _, algo := range append(algos, preferredAlgorithms...) {
		if !slices.Contains(ordered, algo) {
			ordered = append(ordered, algo)
		}
	}

	return ordered
}

// algorithmsFor returns the host key algorithms that use keys of keyType.
func algorithmsFor(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}

	return []string{keyType}
}

// Pin records key as the host key of the box name, whose ssh directory is
// sshDir, if no key is pinned for it yet. A key already pinned is left alone,
// and a different one is a MismatchError. The caller holds the box's lock.
func Pin(sshDir, name string, key ssh.PublicKey) error {
	path := Path(sshDir)

	pinned, err := check(path, name, key)
	if err != nil || pinned {
		return err
	}

	// Anything else in the file is kept: an ssh that an earlier codebox let
	// write it may have recorded the box's address there too.
	existing, err := os.ReadFile(path) //nolint:gosec // G304: path is built from the data dir and a validated box name.
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	if len(existing) > 0 && !bytes.HasSuffix(existing, []byte("\n")) {
		existing = append(existing, '\n')
	}

	line := knownhosts.Line([]string{Alias(name)}, key) + "\n"

	if err := atomicfile.Write(path, append(existing, line...), filePerm); err != nil {
		return fmt.Errorf("pinning the box's host key in %s: %w", path, err)
	}

	return nil
}

// Pinned reports whether a host key is pinned for the box name, whose ssh
// directory is sshDir. A file that cannot be read is an error: it is not the
// same as having nothing pinned.
func Pinned(sshDir, name string) (bool, error) {
	pinned, err := check(Path(sshDir), name, noKey)
	if errors.Is(err, ErrMismatch) {
		return true, nil
	}

	return pinned, err
}

// noKey stands in for the key a box presents, to learn whether any key is
// pinned for it: no box presents it, so it matches none.
var noKey = func() ssh.PublicKey {
	key, err := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		panic(err) // A zero key of the right size is always accepted.
	}

	return key
}()

// Reset forgets the host key pinned for a box, whose ssh directory is sshDir,
// so that the key of its next VM is accepted. The caller holds the box's
// lock.
func Reset(sshDir string) error {
	if err := os.Remove(Path(sshDir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("forgetting the box's pinned host key: %w", err)
	}

	return nil
}

// noRemote stands in for the address a key arrived from. Keys are pinned
// under the box's alias, which is all that is matched.
var noRemote net.Addr = &net.TCPAddr{IP: net.IPv4zero}

// check compares key with the keys pinned for the box name in the file at
// path. It reports whether any key is pinned, and returns a MismatchError if
// key is not one of them. A file that cannot be read is an error: it is not
// the same as having nothing pinned.
func check(path, name string, key ssh.PublicKey) (pinned bool, err error) {
	verify, err := knownhosts.New(path)

	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("reading the box's pinned host key from %s: %w", path, err)
	}

	// An entry without a port is for port 22, and that is how the alias is
	// recorded, by OpenSSH as well.
	err = verify(net.JoinHostPort(Alias(name), "22"), noRemote, key)

	var keyErr *knownhosts.KeyError

	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &keyErr) && len(keyErr.Want) == 0:
		return false, nil
	case errors.As(err, &keyErr):
		return true, &MismatchError{Name: name, Path: path, Presented: key}
	default:
		return false, fmt.Errorf("checking the box's host key against %s: %w", path, err)
	}
}
