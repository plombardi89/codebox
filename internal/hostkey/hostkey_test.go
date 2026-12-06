package hostkey_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/plombardi89/codebox/internal/hostkey"
)

// remote is where a host key arrived from. The alias, not the address, is
// what a key is pinned under.
var remote net.Addr = &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 2222}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("converting key: %v", err)
	}

	return key
}

func readFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}

	return string(data)
}

func TestPathAndAlias(t *testing.T) {
	if got := hostkey.Path("/data/mybox/ssh"); got != "/data/mybox/ssh/known_hosts" {
		t.Errorf("Path = %q", got)
	}

	if got := hostkey.Alias("mybox"); got != "codebox-mybox" {
		t.Errorf("Alias = %q", got)
	}
}

// TestVerifier_AcceptsTheFirstKeyWithoutPinningIt: with nothing pinned, the
// key is accepted and reported, for a caller holding the box's lock to pin.
// The verifier itself writes nothing.
func TestVerifier_AcceptsTheFirstKeyWithoutPinningIt(t *testing.T) {
	sshDir := t.TempDir()
	key := newKey(t)

	v := hostkey.NewVerifier(sshDir, "mybox")

	if err := v.Check("192.0.2.1:2222", remote, key); err != nil {
		t.Fatalf("Check: %v", err)
	}

	if got := v.Unpinned(); got == nil || !keysEqual(got, key) {
		t.Errorf("Unpinned = %v, want the key presented", got)
	}

	if _, err := os.Stat(hostkey.Path(sshDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the verifier wrote the known_hosts file (stat error %v)", err)
	}
}

// TestPin_WritesTheKeyUnderTheAlias: the file is owner-only and holds the key
// under the box's alias, which OpenSSH is given as HostKeyAlias.
func TestPin_WritesTheKeyUnderTheAlias(t *testing.T) {
	sshDir := t.TempDir()
	key := newKey(t)

	if err := hostkey.Pin(sshDir, "mybox", key); err != nil {
		t.Fatalf("Pin: %v", err)
	}

	path := hostkey.Path(sshDir)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("known_hosts perm = %04o, want 0600", perm)
	}

	if want := knownhosts.Line([]string{"codebox-mybox"}, key) + "\n"; readFile(t, path) != want {
		t.Errorf("known_hosts = %q, want %q", readFile(t, path), want)
	}
}

// TestVerifier_ChecksThePinnedKey wherever the box is reached: the alias, not
// the address, identifies it.
func TestVerifier_ChecksThePinnedKey(t *testing.T) {
	sshDir := t.TempDir()
	key := newKey(t)

	if err := hostkey.Pin(sshDir, "mybox", key); err != nil {
		t.Fatalf("Pin: %v", err)
	}

	v := hostkey.NewVerifier(sshDir, "mybox")

	for _, host := range []string{"codebox-mybox-1.tail.ts.net:2222", "203.0.113.9:2222"} {
		if err := v.Check(host, remote, key); err != nil {
			t.Errorf("Check(%s) = %v for the pinned key", host, err)
		}
	}

	if got := v.Unpinned(); got != nil {
		t.Errorf("Unpinned = %v for a key that is pinned", got)
	}
}

// TestVerifier_RefusesAnotherKey explains what a changed key means and how to
// recover, and leaves the pinned key alone.
func TestVerifier_RefusesAnotherKey(t *testing.T) {
	sshDir := t.TempDir()

	if err := hostkey.Pin(sshDir, "mybox", newKey(t)); err != nil {
		t.Fatalf("Pin: %v", err)
	}

	path := hostkey.Path(sshDir)
	before := readFile(t, path)
	presented := newKey(t)

	v := hostkey.NewVerifier(sshDir, "mybox")

	err := v.Check("192.0.2.1:2222", remote, presented)
	if !errors.Is(err, hostkey.ErrMismatch) {
		t.Fatalf("Check = %v, want ErrMismatch", err)
	}

	for _, want := range []string{
		`"mybox"`, path, ssh.FingerprintSHA256(presented), "rebuilt outside codebox", "intercepting",
		"codebox up mybox --recreate", "delete " + path,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to mention %q", err, want)
		}
	}

	if v.Unpinned() != nil {
		t.Error("a refused key was reported for pinning")
	}

	if readFile(t, path) != before {
		t.Error("the pinned key was changed")
	}
}

// TestVerifier_AKeyOfAnotherTypeIsAChange: a box that suddenly offers only an
// RSA key, when an ed25519 key is pinned, is not a new box. OpenSSH agrees.
func TestVerifier_AKeyOfAnotherTypeIsAChange(t *testing.T) {
	sshDir := t.TempDir()

	if err := hostkey.Pin(sshDir, "mybox", newKey(t)); err != nil {
		t.Fatalf("Pin: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}

	pub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("converting key: %v", err)
	}

	if err := hostkey.NewVerifier(sshDir, "mybox").Check("", remote, pub); !errors.Is(err, hostkey.ErrMismatch) {
		t.Errorf("Check = %v, want ErrMismatch", err)
	}
}

// TestVerifier_ReadsWhatOpenSSHWrites: ssh with HashKnownHosts, the default
// on Debian and Ubuntu, pins the key under a hash of the alias.
func TestVerifier_ReadsWhatOpenSSHWrites(t *testing.T) {
	sshDir := t.TempDir()
	key := newKey(t)

	line := knownhosts.Line([]string{knownhosts.HashHostname("codebox-mybox")}, key) + "\n"
	if err := os.WriteFile(hostkey.Path(sshDir), []byte(line), 0o600); err != nil {
		t.Fatalf("writing known_hosts: %v", err)
	}

	v := hostkey.NewVerifier(sshDir, "mybox")

	if err := v.Check("", remote, key); err != nil {
		t.Errorf("Check = %v for the key pinned under a hashed alias", err)
	}

	if err := v.Check("", remote, newKey(t)); !errors.Is(err, hostkey.ErrMismatch) {
		t.Errorf("Check = %v for another key, want ErrMismatch", err)
	}
}

// TestVerifier_IgnoresKeysOfOtherHosts: only the alias identifies the box,
// so a key recorded for an address -- as OpenSSH does with CheckHostIP -- or
// for another name pins nothing.
func TestVerifier_IgnoresKeysOfOtherHosts(t *testing.T) {
	sshDir := t.TempDir()

	other := knownhosts.Line([]string{"192.0.2.1", "codebox-other"}, newKey(t)) + "\n"
	if err := os.WriteFile(hostkey.Path(sshDir), []byte(other), 0o600); err != nil {
		t.Fatalf("writing known_hosts: %v", err)
	}

	v := hostkey.NewVerifier(sshDir, "mybox")
	key := newKey(t)

	if err := v.Check("192.0.2.1:2222", remote, key); err != nil {
		t.Fatalf("Check = %v, want the key accepted as the first", err)
	}

	if err := hostkey.Pin(sshDir, "mybox", key); err != nil {
		t.Fatalf("Pin: %v", err)
	}

	if got := readFile(t, hostkey.Path(sshDir)); !strings.HasPrefix(got, other) ||
		!strings.Contains(got, knownhosts.Line([]string{"codebox-mybox"}, key)) {
		t.Errorf("known_hosts = %q, want the other entries kept and the box's key added", got)
	}
}

// TestVerifier_FailsClosedOnAnUnreadableFile: a pin that cannot be read is
// not "nothing pinned".
func TestVerifier_FailsClosedOnAnUnreadableFile(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, path string){
		"garbage": func(t *testing.T, path string) {
			t.Helper()

			if err := os.WriteFile(path, []byte("not a known_hosts line\n"), 0o600); err != nil {
				t.Fatalf("writing: %v", err)
			}
		},
		"a directory": func(t *testing.T, path string) {
			t.Helper()

			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sshDir := t.TempDir()
			setup(t, hostkey.Path(sshDir))

			v := hostkey.NewVerifier(sshDir, "mybox")
			if err := v.Check("", remote, newKey(t)); err == nil || v.Unpinned() != nil {
				t.Errorf("Check = %v, Unpinned = %v; want the key refused", err, v.Unpinned())
			}

			if err := hostkey.Pin(sshDir, "mybox", newKey(t)); err == nil {
				t.Error("Pin succeeded over an unreadable file")
			}
		})
	}
}

// TestVerifier_RefusesARevokedKey marked @revoked, as OpenSSH does.
func TestVerifier_RefusesARevokedKey(t *testing.T) {
	sshDir := t.TempDir()
	key := newKey(t)

	line := "@revoked " + knownhosts.Line([]string{"*"}, key) + "\n"
	if err := os.WriteFile(hostkey.Path(sshDir), []byte(line), 0o600); err != nil {
		t.Fatalf("writing known_hosts: %v", err)
	}

	v := hostkey.NewVerifier(sshDir, "mybox")
	if err := v.Check("", remote, key); err == nil || v.Unpinned() != nil {
		t.Errorf("Check = %v, Unpinned = %v; want the revoked key refused", err, v.Unpinned())
	}
}

// TestPin_KeepsAPinnedKey: pinning the same key again changes nothing, and a
// different one is refused, leaving the first in place.
func TestPin_KeepsAPinnedKey(t *testing.T) {
	sshDir := t.TempDir()
	key := newKey(t)

	if err := hostkey.Pin(sshDir, "mybox", key); err != nil {
		t.Fatalf("Pin: %v", err)
	}

	path := hostkey.Path(sshDir)
	before := readFile(t, path)

	if err := hostkey.Pin(sshDir, "mybox", key); err != nil {
		t.Errorf("Pin of the pinned key = %v", err)
	}

	if err := hostkey.Pin(sshDir, "mybox", newKey(t)); !errors.Is(err, hostkey.ErrMismatch) {
		t.Errorf("Pin of another key = %v, want ErrMismatch", err)
	}

	if readFile(t, path) != before {
		t.Errorf("known_hosts = %q, want it unchanged: %q", readFile(t, path), before)
	}
}

// TestPin_AppendsToAFileWithoutATrailingNewline, as a hand-edited one may be.
func TestPin_AppendsToAFileWithoutATrailingNewline(t *testing.T) {
	sshDir := t.TempDir()
	other := knownhosts.Line([]string{"192.0.2.1"}, newKey(t))

	if err := os.WriteFile(hostkey.Path(sshDir), []byte(other), 0o600); err != nil {
		t.Fatalf("writing known_hosts: %v", err)
	}

	key := newKey(t)

	if err := hostkey.Pin(sshDir, "mybox", key); err != nil {
		t.Fatalf("Pin: %v", err)
	}

	want := other + "\n" + knownhosts.Line([]string{"codebox-mybox"}, key) + "\n"
	if got := readFile(t, hostkey.Path(sshDir)); got != want {
		t.Errorf("known_hosts = %q, want %q", got, want)
	}
}

// TestReset forgets the pinned key, so a rebuilt VM's key is accepted.
func TestReset(t *testing.T) {
	sshDir := t.TempDir()

	if err := hostkey.Pin(sshDir, "mybox", newKey(t)); err != nil {
		t.Fatalf("Pin: %v", err)
	}

	if err := hostkey.Reset(sshDir); err != nil {
		t.Fatalf("Reset: %v", err)
	}

	if _, err := os.Stat(hostkey.Path(sshDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("known_hosts still exists (stat error %v)", err)
	}

	// Nothing pinned is nothing to forget.
	if err := hostkey.Reset(sshDir); err != nil {
		t.Errorf("Reset with nothing pinned = %v", err)
	}

	if err := hostkey.Reset(filepath.Join(sshDir, "missing")); err != nil {
		t.Errorf("Reset of a missing directory = %v", err)
	}
}

func TestReset_ReportsAFailure(t *testing.T) {
	sshDir := t.TempDir()

	// A non-empty directory where the file should be cannot be removed.
	if err := os.MkdirAll(filepath.Join(hostkey.Path(sshDir), "x"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := hostkey.Reset(sshDir); err == nil {
		t.Error("Reset reported success but the pin is still there")
	}
}

// TestPin_ReportsTheFileItCannotWrite: ssh connects to no box whose key is
// not pinned, so a failure to pin is an error the user must be able to act on.
func TestPin_ReportsTheFileItCannotWrite(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write to a read-only directory")
	}

	sshDir := t.TempDir()
	if err := os.Chmod(sshDir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	t.Cleanup(func() { _ = os.Chmod(sshDir, 0o700) })

	if err := hostkey.Pin(sshDir, "mybox", newKey(t)); err == nil || !strings.Contains(err.Error(), hostkey.Path(sshDir)) {
		t.Errorf("Pin = %v, want an error naming %s", err, hostkey.Path(sshDir))
	}
}

// TestPinned reports whether any key is pinned for the box: under its alias,
// hashed or not, and not for another host. A file that cannot be read is an
// error, not "nothing pinned".
func TestPinned(t *testing.T) {
	key := newKey(t)

	for name, tt := range map[string]struct {
		content string
		want    bool
	}{
		"no file":            {},
		"the box's key":      {content: knownhosts.Line([]string{"codebox-mybox"}, key), want: true},
		"hashed":             {content: knownhosts.Line([]string{knownhosts.HashHostname("codebox-mybox")}, key), want: true},
		"another host's key": {content: knownhosts.Line([]string{"192.0.2.1", "codebox-other"}, key)},
	} {
		t.Run(name, func(t *testing.T) {
			sshDir := t.TempDir()

			if tt.content != "" {
				if err := os.WriteFile(hostkey.Path(sshDir), []byte(tt.content+"\n"), 0o600); err != nil {
					t.Fatalf("writing known_hosts: %v", err)
				}
			}

			if got, err := hostkey.Pinned(sshDir, "mybox"); err != nil || got != tt.want {
				t.Errorf("Pinned = (%v, %v), want %v", got, err, tt.want)
			}
		})
	}

	t.Run("unreadable", func(t *testing.T) {
		sshDir := t.TempDir()
		if err := os.WriteFile(hostkey.Path(sshDir), []byte("not a known_hosts line\n"), 0o600); err != nil {
			t.Fatalf("writing known_hosts: %v", err)
		}

		if got, err := hostkey.Pinned(sshDir, "mybox"); err == nil {
			t.Errorf("Pinned = %v, want an error", got)
		}
	})
}

// TestVerifier_HostKeyAlgorithms asks for a key of a type already pinned
// first: the box has several, and the one it offers otherwise depends on
// the client's preference. With none pinned, ed25519 comes first, as it does
// for OpenSSH, so both pin the same key.
func TestVerifier_HostKeyAlgorithms(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}

	ecPub, err := ssh.NewPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatalf("converting key: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}

	rsaPub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("converting key: %v", err)
	}

	for name, tt := range map[string]struct {
		pinned []ssh.PublicKey
		first  []string
	}{
		"nothing pinned": {first: []string{ssh.KeyAlgoED25519}},
		"ECDSA pinned":   {pinned: []ssh.PublicKey{ecPub}, first: []string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519}},
		"RSA pinned": {
			pinned: []ssh.PublicKey{rsaPub},
			first:  []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoED25519},
		},
	} {
		t.Run(name, func(t *testing.T) {
			sshDir := t.TempDir()

			for _, k := range tt.pinned {
				if err := hostkey.Pin(sshDir, "mybox", k); err != nil {
					t.Fatalf("Pin: %v", err)
				}
			}

			got := hostkey.NewVerifier(sshDir, "mybox").HostKeyAlgorithms()

			if len(got) < len(tt.first) || !slices.Equal(got[:len(tt.first)], tt.first) {
				t.Errorf("HostKeyAlgorithms = %v, want it to start with %v", got, tt.first)
			}

			for _, algo := range got {
				if n := countOf(got, algo); n != 1 {
					t.Errorf("HostKeyAlgorithms = %v lists %s %d times", got, algo, n)
				}
			}

			if slices.Contains(got, ssh.KeyAlgoRSA) {
				t.Errorf("HostKeyAlgorithms = %v includes SHA-1 RSA", got)
			}
		})
	}
}

func countOf(s []string, v string) int {
	n := 0

	for _, x := range s {
		if x == v {
			n++
		}
	}

	return n
}

func keysEqual(a, b ssh.PublicKey) bool {
	return string(a.Marshal()) == string(b.Marshal())
}
