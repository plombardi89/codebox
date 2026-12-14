// Package tailnet reads the local machine's view of its tailnet, through the
// Tailscale CLI, and finds boxes' machines on it.
//
// A box joins the tailnet asking for the hostname codebox-<name>, but that is
// not necessarily the name it gets. Tailscale keeps machine names unique, and
// a machine that has gone away keeps its name -- for up to an hour if it was
// ephemeral, and indefinitely otherwise, since logging out does not release
// it. A recreated box therefore often joins as codebox-<name>-1, and the
// MagicDNS name codebox-<name> keeps pointing at its dead predecessor.
//
// The requested hostname is preserved, though, so the box can be found by
// asking the local Tailscale client which online machine reports it -- and
// carries the box tag: a box's machine is trusted by its hostname and its
// tag alone, which only the auth keys the tailnet's policy lets carry the tag
// can give a machine.
package tailnet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/boxname"
)

// Errors returned when reading the tailnet, and finding a box on it.
var (
	// ErrCLINotFound means the tailscale command is not installed here.
	ErrCLINotFound = errors.New("the tailscale command was not found")

	// ErrNotRunning means this machine is not connected to a tailnet.
	ErrNotRunning = errors.New("this machine is not connected to Tailscale")

	// ErrPeerNotOnline means no online machine with the box tag reports the
	// box's hostname.
	ErrPeerNotOnline = errors.New("no online machine on the tailnet is the box's")

	// ErrAmbiguousPeer means several online machines with the box tag
	// report the box's hostname.
	ErrAmbiguousPeer = errors.New("more than one online machine on the tailnet claims to be the box")

	// ErrUntagged means a machine reports the box's hostname, but does not
	// carry the box tag, and is not taken for the box.
	ErrUntagged = errors.New("a machine on the tailnet has the box's hostname, but not the box tag")

	// ErrNoHostKeys means the box's machine advertises no SSH host key that
	// can be checked, so it is not connected to.
	ErrNoHostKeys = errors.New("the box's machine advertises no SSH host keys codebox can check")
)

// DefaultTag is the tag a box's machine must carry, unless TagEnv names
// another.
const DefaultTag = "tag:codebox"

// TagEnv names the environment variable that overrides DefaultTag, for a
// tailnet whose boxes' auth keys give them another tag.
const TagEnv = "CODEBOX_TAILSCALE_TAG"

// Tag returns the tag a box's machine must carry.
func Tag() string {
	if tag := os.Getenv(TagEnv); tag != "" {
		return tag
	}

	return DefaultTag
}

// Hostname returns the hostname the box name joins the tailnet with.
func Hostname(name string) string {
	return boxname.HostPrefix + name
}

// macOSAppCLI is where the Mac App Store and standalone apps install the CLI,
// which is not on PATH by default.
const macOSAppCLI = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"

// fallbackCLI is where to look for the CLI when it is not on PATH, or "" for
// nowhere. Tests replace it, so that what they find does not depend on
// whether the machine running them has the Tailscale app.
//
//nolint:gochecknoglobals // A seam for tests.
var fallbackCLI = appCLI(runtime.GOOS)

// appCLI returns where the Tailscale app installs the CLI on goos, or "" if
// it installs none off PATH there.
func appCLI(goos string) string {
	if goos == "darwin" {
		return macOSAppCLI
	}

	return ""
}

// status is the subset of 'tailscale status --json' codebox reads.
type status struct {
	BackendState   string
	Peer           map[string]*peerStatus
	CurrentTailnet *struct {
		MagicDNSEnabled bool
	}
}

type peerStatus struct {
	ID           string
	HostName     string
	DNSName      string
	Online       bool
	Expired      bool
	TailscaleIPs []netip.Addr
	Tags         []string
	SSHHostKeys  []string `json:"sshHostKeys"`
}

// Peer is another machine on the tailnet, as this one sees it.
type Peer struct {
	// ID is the machine's stable node ID, which it keeps for as long as it
	// is on the tailnet: a box's VM rebuilt is another machine, with
	// another ID.
	ID string

	// HostName is the hostname the machine asked for, and DNSName its
	// MagicDNS name, without the trailing dot.
	HostName, DNSName string

	IPs []netip.Addr

	Online, Expired bool

	Tags []string

	// HostKeys are the SSH host keys the machine advertises, in
	// authorized_keys format: the keys Tailscale SSH presents.
	HostKeys []string

	// MagicDNS is whether the tailnet has MagicDNS, which decides what the
	// machine is reached at.
	MagicDNS bool
}

// Address returns what to connect to the machine at: its MagicDNS name, or
// its Tailscale IP when MagicDNS is disabled on the tailnet, or "" if it
// reports neither. Of its IPs, its IPv4 address is preferred: a box may run
// Tailscale with an MTU too small for IPv6.
func (p *Peer) Address() string {
	if p.MagicDNS && p.DNSName != "" {
		return p.DNSName
	}

	var found netip.Addr

	for _, ip := range p.IPs {
		if ip.Is4() {
			return ip.String()
		}

		if !found.IsValid() {
			found = ip
		}
	}

	if found.IsValid() {
		return found.String()
	}

	return ""
}

// Tagged reports whether the machine carries tag.
func (p *Peer) Tagged(tag string) bool {
	return slices.Contains(p.Tags, tag)
}

// Name returns the machine's name for messages: its MagicDNS name, or its
// hostname.
func (p *Peer) Name() string {
	if p.DNSName != "" {
		return p.DNSName
	}

	return p.HostName
}

// PublicKeys returns the SSH host keys the machine advertises. A machine
// that advertises none, or one that cannot be read, is ErrNoHostKeys: what
// it presents could not be checked.
func (p *Peer) PublicKeys() ([]ssh.PublicKey, error) {
	if len(p.HostKeys) == 0 {
		return nil, fmt.Errorf("%s: %w", p.Name(), ErrNoHostKeys)
	}

	keys := make([]ssh.PublicKey, 0, len(p.HostKeys))

	for _, line := range p.HostKeys {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("%s: %w: reading %q: %w", p.Name(), ErrNoHostKeys, line, err)
		}

		keys = append(keys, key)
	}

	return keys, nil
}

// Status is the tailnet as this machine saw it at one moment.
type Status struct {
	Peers []*Peer
}

// Read reads the tailnet through the local Tailscale CLI.
func Read(ctx context.Context) (*Status, error) {
	raw, err := cliStatus(ctx)
	if err != nil {
		return nil, err
	}

	return parse(raw)
}

// parse reads raw, the output of 'tailscale status --json'.
func parse(raw []byte) (*Status, error) {
	var st status
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parsing 'tailscale status --json': %w", err)
	}

	if st.BackendState != "Running" {
		return nil, fmt.Errorf("%w (state %q)", ErrNotRunning, st.BackendState)
	}

	magicDNS := st.CurrentTailnet == nil || st.CurrentTailnet.MagicDNSEnabled

	out := &Status{}

	for _, p := range st.Peer {
		if p == nil {
			continue
		}

		out.Peers = append(out.Peers, &Peer{
			ID: p.ID, HostName: p.HostName, DNSName: strings.TrimSuffix(p.DNSName, "."),
			IPs: p.TailscaleIPs, Online: p.Online, Expired: p.Expired, Tags: p.Tags, HostKeys: p.SSHHostKeys,
			MagicDNS: magicDNS,
		})
	}

	slices.SortFunc(out.Peers, func(a, b *Peer) int { return strings.Compare(a.ID, b.ID) })

	return out, nil
}

// Namesakes returns the machines that have the hostname the box name joins
// with, and have not expired, whatever their tags, online or not.
func (s *Status) Namesakes(name string) []*Peer {
	hostname := Hostname(name)

	var out []*Peer

	for _, p := range s.Peers {
		if strings.EqualFold(p.HostName, hostname) && !p.Expired {
			out = append(out, p)
		}
	}

	return out
}

// Box returns the box name's machine: the one online machine with its
// hostname and tag, and none of the IDs in exclude -- machines a create
// found before it made the box's, which are not the box's new one.
func (s *Status) Box(name, tag string, exclude []string) (*Peer, error) {
	hostname := Hostname(name)

	var online, offline, untagged []*Peer

	for _, p := range s.Namesakes(name) {
		switch {
		case slices.Contains(exclude, p.ID):
		case !p.Tagged(tag):
			untagged = append(untagged, p)
		case !p.Online:
			offline = append(offline, p)
		default:
			online = append(online, p)
		}
	}

	switch len(online) {
	case 1:
		switch {
		case online[0].Address() == "":
			return nil, fmt.Errorf("%w: %s reports no address", ErrPeerNotOnline, hostname)

		// The ID tells one machine from another -- a rebuilt box's from
		// its predecessor's, in codebox's known_hosts as in a wait for a
		// box's new machine -- so a machine without one is not used.
		case online[0].ID == "":
			return nil, fmt.Errorf("%w: %s reports no node ID", ErrPeerNotOnline, hostname)
		}

		return online[0], nil

	case 0:
		if len(untagged) > 0 {
			p := untagged[0]

			return nil, fmt.Errorf("%w: %s has hostname %s and tags %v, not %s; codebox does not take it for "+
				"box %q", ErrUntagged, p.Name(), hostname, p.Tags, tag, name)
		}

		if len(offline) > 0 {
			return nil, fmt.Errorf("%w: %s (%d offline machine(s) have it)", ErrPeerNotOnline, hostname, len(offline))
		}

		return nil, fmt.Errorf("%w: %s", ErrPeerNotOnline, hostname)

	default:
		names := make([]string, 0, len(online))
		for _, p := range online {
			names = append(names, p.Name())
		}

		return nil, fmt.Errorf("%w: %s is reported by %s", ErrAmbiguousPeer, hostname, strings.Join(names, ", "))
	}
}

// Boxes returns the machines that carry tag and a box's hostname, and have
// not expired, online or not, by the name of the box each claims to be.
func (s *Status) Boxes(tag string) map[string][]*Peer {
	out := map[string][]*Peer{}

	for _, p := range s.Peers {
		name, ok := strings.CutPrefix(strings.ToLower(p.HostName), boxname.HostPrefix)
		if !ok || p.Expired || !p.Tagged(tag) || boxname.Validate(name) != nil {
			continue
		}

		out[name] = append(out[name], p)
	}

	return out
}

// cliStatus runs 'tailscale status --json'.
func cliStatus(ctx context.Context) ([]byte, error) {
	bin, err := findCLI()
	if err != nil {
		return nil, err
	}

	var stderr bytes.Buffer

	// G204: bin comes from exec.LookPath or a fixed path, with fixed arguments.
	cmd := exec.CommandContext(ctx, bin, "status", "--json") //nolint:gosec // See note above.
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		// A canceled lookup is not a disconnected client.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}

		return nil, fmt.Errorf("%w: 'tailscale status' failed: %w: %s",
			ErrNotRunning, err, strings.TrimSpace(stderr.String()))
	}

	return out, nil
}

func findCLI() (string, error) {
	if bin, err := exec.LookPath("tailscale"); err == nil {
		return bin, nil
	}

	if fallbackCLI != "" {
		if _, err := os.Stat(fallbackCLI); err == nil {
			return fallbackCLI, nil
		}
	}

	return "", ErrCLINotFound
}
