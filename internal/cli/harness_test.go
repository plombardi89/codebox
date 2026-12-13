package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// testEnv is a temporary data directory plus a root command wired to it, a
// fake provider, and a fake tailnet.
type testEnv struct {
	dataDir  string
	home     string
	root     *cobra.Command
	out      *bytes.Buffer
	errOut   *bytes.Buffer
	provider *fakeProvider
	tailnet  *fakeTailnet
}

// newTestEnv builds a root command with one fake provider, named "hetzner",
// over an empty temporary data directory and an empty tailnet.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	fake := newFakeProvider("hetzner")

	env := newTestEnvWith(t, fake)
	env.provider = fake

	return env
}

// newTestEnvWith builds a root command with the given providers over an empty
// temporary data directory and an empty tailnet, with output captured so
// assertions can be made on what the user would see. The caller sets
// env.provider.
func newTestEnvWith(t *testing.T, providers ...provider.Provider) *testEnv {
	t.Helper()

	// Keep tests hermetic: with an empty PATH, mutagen.EnsureInstalled fails
	// and the best-effort sync cleanup in down/rm is skipped, so running the
	// suite never starts a mutagen daemon on the developer's machine.
	t.Setenv("PATH", "")

	// 'ssh --user-ssh-config' adds an Include to ~/.ssh/config, and box
	// locks are kept under the home directory: both must be the test's
	// own, not the developer's.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(tailnet.TagEnv, "")

	reg := provider.NewRegistry()
	for _, p := range providers {
		reg.MustRegister(p)
	}

	root := NewRootCommand(reg, slog.New(slog.DiscardHandler), new(slog.LevelVar))

	env := &testEnv{
		dataDir: shortTempDir(t),
		home:    home,
		root:    root,
		out:     &bytes.Buffer{},
		errOut:  &bytes.Buffer{},
		tailnet: stubTailnet(t),
	}

	root.SetOut(env.out)
	root.SetErr(env.errOut)
	// Commands that prompt must see a non-terminal, so they refuse rather
	// than block.
	root.SetIn(strings.NewReader(""))

	return env
}

// shortTempDir returns a temporary directory with a short path. One from
// t.TempDir, named after the test, can be too long a data directory for file
// sync's mutagen daemon, whose socket is in it.
func shortTempDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "cb")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}

	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("removing %s: %v", dir, err)
		}
	})

	return dir
}

// run executes the command tree with --data-dir pointed at the test directory.
func (e *testEnv) run(args ...string) error {
	e.out.Reset()
	e.errOut.Reset()

	e.root.SetArgs(append(args, "--data-dir", e.dataDir))

	return e.root.ExecuteContext(context.Background())
}

// runComplete drives cobra's completion machinery.
//
// The final argument is the word being completed, so --data-dir has to be
// inserted before it rather than appended as run does.
func (e *testEnv) runComplete(args ...string) error {
	e.out.Reset()
	e.errOut.Reset()

	last := args[len(args)-1]
	head := args[:len(args)-1]

	full := append([]string{"__complete"}, head...)
	full = append(full, "--data-dir", e.dataDir, last)

	e.root.SetArgs(full)

	return e.root.ExecuteContext(context.Background())
}

// --- the tailnet ------------------------------------------------------------

// fakeTailnet stands in for this machine's view of the tailnet.
type fakeTailnet struct {
	mu    sync.Mutex
	peers []*tailnet.Peer
	err   error
	reads int

	// onRead, if set, is called on every read, before it answers.
	onRead func(reads int)
}

// stubTailnet replaces the tailnet with an empty fake one for the duration
// of a test.
func stubTailnet(t *testing.T) *fakeTailnet {
	t.Helper()

	f := &fakeTailnet{}
	orig := readTailnet
	readTailnet = f.read

	t.Cleanup(func() { readTailnet = orig })

	return f
}

func (f *fakeTailnet) read(context.Context) (*tailnet.Status, error) {
	f.mu.Lock()
	f.reads++
	reads, onRead := f.reads, f.onRead
	f.mu.Unlock()

	if onRead != nil {
		onRead(reads)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return nil, f.err
	}

	st := &tailnet.Status{}

	for _, p := range f.peers {
		peer := *p
		st.Peers = append(st.Peers, &peer)
	}

	return st, nil
}

// add puts peers on the tailnet.
func (f *fakeTailnet) add(peers ...*tailnet.Peer) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.peers = append(f.peers, peers...)
}

// set replaces the tailnet's peers.
func (f *fakeTailnet) set(peers ...*tailnet.Peer) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.peers = peers
}

// fail makes every later read fail with err, or succeed again with nil.
func (f *fakeTailnet) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.err = err
}

// testNode is the stable node ID of the box mybox's machine, as onTailnet
// puts it on the tailnet, at tailnetName, and testAlias its node alias.
const (
	testNode    = "n1"
	tailnetName = "codebox-mybox-1.tail.ts.net"
)

// testAlias is the node alias of the box mybox's machine testNode.
var testAlias = sshconfig.NodeAlias("mybox", testNode)

// onTailnet puts the box mybox's machine testNode on the tailnet, at
// tailnetName: a box recreated, which joined as codebox-mybox-1.
func (e *testEnv) onTailnet() {
	p := boxPeer("mybox", testNode)
	p.DNSName = tailnetName
	e.tailnet.add(p)
}

// boxSSHOptions returns the options codebox runs ssh with to reach the box
// mybox's machine testNode at host, through codebox's own ssh_config: the
// config file, the machine's address, and the options that check its host
// key against what the tailnet listed.
func boxSSHOptions(env *testEnv, host string) []string {
	return []string{
		"-F", sshconfig.ConfigPath(env.dataDir), "-o", "HostName=" + host,
		"-o", `UserKnownHostsFile="` + sshconfig.KnownHostsPath(env.dataDir) + `"`,
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlias=" + testAlias, "-o", "StrictHostKeyChecking=yes",
	}
}

// testHostKey is the host key of the machines boxPeer makes.
var testHostKey = func() ssh.Signer {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		panic(err)
	}

	return signer
}()

// boxPeer returns the online machine id of the box name, tagged as boxes
// are, reached at codebox-<name>.tail.ts.net, with testHostKey.
func boxPeer(name, id string) *tailnet.Peer {
	return &tailnet.Peer{
		ID: id, HostName: "codebox-" + name, DNSName: "codebox-" + name + ".tail.ts.net", MagicDNS: true,
		Online: true, Tags: []string{tailnet.DefaultTag}, HostKeys: []string{authorizedKey(testHostKey.PublicKey())},
	}
}

// authorizedKey renders key as the tailnet lists a machine's host keys.
func authorizedKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// --- SSH servers standing in for boxes --------------------------------------

// testSSHServer is an SSH server on 127.0.0.1 that records the commands it is
// asked to run, and the subsystems, as "subsystem <name>".
type testSSHServer struct {
	port int

	// hostKey is the host key it presents.
	hostKey ssh.PublicKey

	// answer, if set, gives a command's output and exit status.
	answer func(command string) (string, uint32)

	mu       sync.Mutex
	commands []string
}

func (s *testSSHServer) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.commands)
}

// newHostKey generates a host key for a test SSH server.
func newHostKey(t *testing.T) ssh.Signer {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating host key: %v", err)
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	return signer
}

// serveTestSSH runs an SSH server configured with cfg on 127.0.0.1,
// presenting hostKey. A command it is asked to run gets what answer returns
// for it, its output and exit status, and with no answer, nothing and 0.
func serveTestSSH(
	t *testing.T, cfg *ssh.ServerConfig, hostKey ssh.Signer, answer func(command string) (string, uint32),
) *testSSHServer {
	t.Helper()

	cfg.AddHostKey(hostKey)

	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener address %v", ln.Addr())
	}

	srv := &testSSHServer{port: tcpAddr.Port, hostKey: hostKey.PublicKey(), answer: answer}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			go srv.serve(conn, cfg)
		}
	}()

	return srv
}

// noExitStatus, as a command's answer's status, ends the command's session
// without an exit status, as a connection that drops does.
const noExitStatus = ^uint32(0)

// serve handles one connection: sessions may run one command, or start one
// subsystem, which always succeeds at once.
func (s *testSSHServer) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		_ = conn.Close()
		return
	}

	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "sessions only")
			continue
		}

		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}

		go func() {
			for req := range requests {
				var command string

				switch req.Type {
				case "exec":
					var payload struct{ Command string }

					_ = ssh.Unmarshal(req.Payload, &payload)
					command = payload.Command

				case "subsystem":
					var payload struct{ Name string }

					_ = ssh.Unmarshal(req.Payload, &payload)
					command = "subsystem " + payload.Name

				default:
					_ = req.Reply(false, nil)
					continue
				}

				s.mu.Lock()
				s.commands = append(s.commands, command)
				s.mu.Unlock()

				_ = req.Reply(true, nil)

				var (
					out    string
					status uint32
				)

				if s.answer != nil {
					out, status = s.answer(command)
				}

				_, _ = io.WriteString(ch, out)

				if status != noExitStatus {
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				}

				_ = ch.Close()
			}
		}()
	}
}

// markerCheck is the command that asks a box whether it is a podman box.
const markerCheck = "test -e " + boxsetup.PodmanMarker

// startTailscaleSSHServer runs an SSH server that, as Tailscale SSH does, logs
// anyone in with no key, and presents hostKey. It answers the boot check with
// what boot returns, which may block while the box is booting, as a VM that
// cloud-init set up does.
func startTailscaleSSHServer(t *testing.T, hostKey ssh.Signer, boot func() (string, uint32)) *testSSHServer {
	t.Helper()

	return serveTestSSH(t, &ssh.ServerConfig{NoClientAuth: true}, hostKey, func(command string) (string, uint32) {
		switch command {
		case bootCheck:
			return boot()
		case markerCheck:
			return "", 1
		case setupCheck:
			return setUp()
		}

		return "", 0
	})
}

// setUp is cloud-init's answer on a box it has set up.
func setUp() (string, uint32) {
	return `{"status": "done", "extended_status": "done", "errors": []}`, 0
}

// booted is a boot check's answer on a box that has finished booting.
func booted() (string, uint32) { return "running\n", 0 }

// asReady reports whether got are the commands a VM is asked as it becomes
// ready: the boot check, whether it is a podman box, the setup check, then
// each of its services' health, all at once.
func asReady(got []string) bool {
	want := readyChecks()

	return len(got) == len(want) && slices.Equal(got[:3], want[:3]) &&
		slices.Equal(slices.Sorted(slices.Values(got[3:])), slices.Sorted(slices.Values(want[3:])))
}

// readyChecks are the commands a ready VM is asked: the boot check, whether
// it is a podman box, the setup check, then each of its services' health.
func readyChecks() []string {
	checks := []string{bootCheck, markerCheck, setupCheck}

	for _, svc := range boxsetup.Services() {
		checks = append(checks, serviceCheck(svc.Health))
	}

	return checks
}

// fastPolling makes waitForSSH retry quickly for the duration of a test.
func fastPolling(t *testing.T) {
	t.Helper()

	orig := sshPollInterval
	sshPollInterval = 10 * time.Millisecond

	t.Cleanup(func() { sshPollInterval = orig })
}

// sshPortOf points codebox's own SSH connections to boxes at srv's port for
// the duration of a test.
func sshPortOf(t *testing.T, srv *testSSHServer) {
	t.Helper()

	orig := boxSSHPort
	boxSSHPort = srv.port

	t.Cleanup(func() { boxSSHPort = orig })
}

// localPeer returns the online machine id of the box name, reached at
// 127.0.0.1, whose host key is hostKey.
func localPeer(name, id string, hostKey ssh.Signer) *tailnet.Peer {
	p := boxPeer(name, id)
	p.MagicDNS, p.IPs = false, []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	p.HostKeys = []string{authorizedKey(hostKey.PublicKey())}

	return p
}

// readyMachine runs an SSH server that answers over Tailscale SSH as a VM
// that is ready does, on 127.0.0.1, where codebox's own SSH connections to
// boxes go, and returns it, and the box name's machine id, reached there.
func (e *testEnv) readyMachine(t *testing.T, name, id string) (*testSSHServer, *tailnet.Peer) {
	t.Helper()

	fastPolling(t)

	hostKey := newHostKey(t)
	srv := startTailscaleSSHServer(t, hostKey, booted)
	sshPortOf(t, srv)

	return srv, localPeer(name, id, hostKey)
}

// readyBox puts the box name's machine, id, on the tailnet, as readyMachine
// makes it, and returns its server.
func (e *testEnv) readyBox(t *testing.T, name, id string) *testSSHServer {
	t.Helper()

	srv, peer := e.readyMachine(t, name, id)
	e.tailnet.add(peer)

	return srv
}

// joinsOnCreate has the box mybox's machine id, as readyMachine makes it,
// join the tailnet as the provider creates the box's VM, and returns its
// server.
func (e *testEnv) joinsOnCreate(t *testing.T, id string) *testSSHServer {
	t.Helper()

	srv, peer := e.readyMachine(t, "mybox", id)
	e.provider.onCreate = func(provider.Request) error {
		e.tailnet.add(peer)

		return nil
	}

	return srv
}

// machineAt returns a lookup of the box's machine that finds it on
// 127.0.0.1, presenting srv's host key, and points codebox's own SSH
// connections to boxes at srv's port.
func machineAt(t *testing.T, srv *testSSHServer) func(context.Context) (*tailnet.Peer, error) {
	t.Helper()

	sshPortOf(t, srv)

	peer := boxPeer("mybox", "n1")
	peer.MagicDNS, peer.IPs = false, []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	peer.HostKeys = []string{authorizedKey(srv.hostKey)}

	return func(context.Context) (*tailnet.Peer, error) { return peer, nil }
}

// machineAtAddr is machineAt for a server at addr, on 127.0.0.1, presenting
// hostKey, if it is an SSH server at all.
func machineAtAddr(t *testing.T, addr string, hostKey ssh.PublicKey) func(context.Context) (*tailnet.Peer, error) {
	t.Helper()

	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}

	srv := &testSSHServer{hostKey: hostKey}
	if srv.port, err = strconv.Atoi(port); err != nil {
		t.Fatal(err)
	}

	return machineAt(t, srv)
}

// stubExecSSH stands in for running ssh, which 'codebox ssh' replaces itself
// with: an ssh is put on PATH for it to find, and run is called with the
// arguments ssh would be run with.
func stubExecSSH(t *testing.T, run func(args []string)) {
	t.Helper()

	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\nexit 255\n"), 0o700); err != nil {
		t.Fatalf("writing fake ssh: %v", err)
	}

	t.Setenv("PATH", bin)

	orig := execSSH
	execSSH = func(_ string, args, _ []string) error {
		run(args)

		return nil
	}

	t.Cleanup(func() { execSSH = orig })
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }
