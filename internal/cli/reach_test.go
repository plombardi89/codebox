package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// testSSHServer is an SSH server on 127.0.0.1 that accepts one key pair and
// records the commands it is asked to run.
type testSSHServer struct {
	port int

	// exitStatus is reported for every command; hang makes the server never
	// reply, as when the command cuts off the connection it runs over.
	exitStatus uint32
	hang       bool

	mu       sync.Mutex
	commands []string
}

func (s *testSSHServer) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.commands)
}

// startSSHServer runs an SSH server that accepts the key pair in sshDir.
func startSSHServer(t *testing.T, sshDir string) *testSSHServer {
	t.Helper()

	pubBytes, err := os.ReadFile(sshkey.PublicKeyPath(sshDir))
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	authorized, _, _, _, err := ssh.ParseAuthorizedKey(pubBytes)
	if err != nil {
		t.Fatalf("parsing public key: %v", err)
	}

	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating host key: %v", err)
	}

	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), authorized.Marshal()) {
				return &ssh.Permissions{}, nil
			}

			return nil, errors.New("unauthorized")
		},
	}
	cfg.AddHostKey(hostSigner)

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

	srv := &testSSHServer{port: tcpAddr.Port}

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

// serve handles one connection: sessions may run one command, which always
// succeeds.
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
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}

				var payload struct{ Command string }

				_ = ssh.Unmarshal(req.Payload, &payload)

				s.mu.Lock()
				s.commands = append(s.commands, payload.Command)
				hang, status := s.hang, s.exitStatus
				s.mu.Unlock()

				_ = req.Reply(true, nil)

				if hang {
					continue
				}

				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				_ = ch.Close()
			}
		}()
	}
}

// stubTailnet replaces the Tailscale lookup for the duration of a test.
func stubTailnet(t *testing.T, fn func(ctx context.Context, hostname string) (tailnet.Peer, error)) {
	t.Helper()

	orig := resolveTailnet
	resolveTailnet = fn

	t.Cleanup(func() { resolveTailnet = orig })
}

// fastPolling makes waitForSSH retry quickly for the duration of a test.
func fastPolling(t *testing.T) {
	t.Helper()

	orig := sshPollInterval
	sshPollInterval = 10 * time.Millisecond

	t.Cleanup(func() { sshPollInterval = orig })
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// newProbeBox seeds a running tailnet box with a key pair and an SSH server
// that accepts it.
func newProbeBox(t *testing.T, env *testEnv) *state.Box {
	t.Helper()

	box := tailnetBox(state.StatusUp)
	writeExistingBox(t, env, box)

	box.SSHPort = startSSHServer(t, datadir.SSHDir(env.dataDir, box.Name)).port
	env.writeBox(t, box)

	return box
}

func TestWaitForSSH_RetriesUntilTheBoxIsFound(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)
	box := newProbeBox(t, env)

	var calls atomic.Int32

	address := func(context.Context) (string, error) {
		if calls.Add(1) < 3 {
			return "", tailnet.ErrPeerNotOnline
		}

		return "127.0.0.1", nil
	}

	keyPath := sshkey.PrivateKeyPath(datadir.SSHDir(env.dataDir, box.Name))

	host, err := waitForSSH(context.Background(), io.Discard, keyPath, box.SSHPort, 5*time.Second, discardLog(), address)
	if err != nil {
		t.Fatalf("waitForSSH: %v", err)
	}

	if host != "127.0.0.1" || calls.Load() < 3 {
		t.Errorf("host = %q after %d lookups, want 127.0.0.1 after retrying", host, calls.Load())
	}
}

func TestWaitForSSH_ReportsTheLastFailure(t *testing.T) {
	fastPolling(t)

	keyPath := sshkey.PrivateKeyPath(datadir.SSHDir(newTestEnvWithBox(t).dataDir, "mybox"))

	_, err := waitForSSH(context.Background(), io.Discard, keyPath, 2222, 50*time.Millisecond, discardLog(),
		func(context.Context) (string, error) { return "", tailnet.ErrNotRunning })
	if !errors.Is(err, tailnet.ErrNotRunning) {
		t.Errorf("error = %v, want it to carry the lookup failure", err)
	}
}

func TestWaitForSSH_StopsOnCancellation(t *testing.T) {
	keyPath := sshkey.PrivateKeyPath(datadir.SSHDir(newTestEnvWithBox(t).dataDir, "mybox"))

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err := waitForSSH(ctx, io.Discard, keyPath, 2222, time.Hour, discardLog(),
		func(context.Context) (string, error) { return "", tailnet.ErrPeerNotOnline })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the context's", err)
	}

	if time.Since(start) > 2*time.Second {
		t.Error("waitForSSH did not stop promptly when its context ended")
	}
}

// newTestEnvWithBox returns an environment with a box that has a key pair.
func newTestEnvWithBox(t *testing.T) *testEnv {
	t.Helper()

	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	return env
}

// TestUp_RecordsWhereTheBoxWasReached covers a recreated box that joined as
// codebox-<name>-1: the resolved address is what later commands must use.
// The wait also runs without the box lock, so break-glass commands work while
// it is in progress.
func TestUp_RecordsWhereTheBoxWasReached(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)
	newProbeBox(t, env)

	var lockFree atomic.Bool

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		if unlock, err := state.LockBox(env.dataDir, "mybox"); err == nil {
			lockFree.Store(true)

			_ = unlock()
		}

		return tailnet.Peer{Address: "127.0.0.1"}, nil
	})

	if err := env.run("up", "mybox", "--wait", "5s"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if st := loadState(t, env, "mybox"); st.TailscaleHost != "127.0.0.1" {
		t.Errorf("TailscaleHost = %q, want the resolved address recorded", st.TailscaleHost)
	}

	if !lockFree.Load() {
		t.Error("the box lock was held while waiting for SSH")
	}
}

// TestUp_InterruptedWaitKeepsTheTailnetName is the regression test for a box
// made unreachable by Ctrl-C: a failed wait cleared the recorded tailnet name,
// and every later command fell back to the public IP, which the firewall
// denies.
func TestUp_InterruptedWaitKeepsTheTailnetName(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)

	box := tailnetBox(state.StatusUp)
	box.TailscaleHost = "codebox-mybox-1.tail.ts.net"
	writeExistingBox(t, env, box)

	looked := make(chan struct{}, 1)

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		select {
		case looked <- struct{}{}:
		default:
		}

		return tailnet.Peer{}, tailnet.ErrPeerNotOnline
	})

	cancel, done := env.runInBackground("up", "mybox", "--wait", "1h")

	<-looked
	cancel()

	if err := <-done; err == nil {
		t.Fatal("up succeeded although the wait was interrupted")
	}

	if st := loadState(t, env, "mybox"); st.TailscaleHost != "codebox-mybox-1.tail.ts.net" {
		t.Errorf("TailscaleHost = %q after an interrupted wait, want it kept", st.TailscaleHost)
	}
}

func TestUp_WaitFailureExplainsWhatToDo(t *testing.T) {
	fastPolling(t)

	env := newTestEnvWithBox(t)

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		return tailnet.Peer{}, tailnet.ErrNotRunning
	})

	err := env.run("up", "mybox", "--wait", "50ms")
	if err == nil {
		t.Fatal("up succeeded although the box could not be reached")
	}

	for _, want := range []string{"connect this machine to the tailnet", "codebox firewall allow mybox"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to mention %q", err, want)
		}
	}
}

func TestSSH_ManualUsesTheResolvedAddress(t *testing.T) {
	env := newTestEnvWithBox(t)

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		return tailnet.Peer{Address: "codebox-mybox-1.tail.ts.net"}, nil
	})

	if err := env.run("ssh", "mybox", "--manual"); err != nil {
		t.Fatalf("ssh --manual: %v", err)
	}

	if !strings.Contains(env.out.String(), "dev@codebox-mybox-1.tail.ts.net") {
		t.Errorf("output = %q, want the resolved address", env.out)
	}
}

func TestSSH_ManualFallsBackToTheRecordedAddress(t *testing.T) {
	env := newTestEnvWithBox(t)

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		return tailnet.Peer{}, tailnet.ErrNotRunning
	})

	if err := env.run("ssh", "mybox", "--manual"); err != nil {
		t.Fatalf("ssh --manual: %v", err)
	}

	if !strings.Contains(env.out.String(), "dev@codebox-mybox") {
		t.Errorf("output = %q, want the recorded tailnet name", env.out)
	}
}

// TestSSH_PublicConnectsToTheIP covers the break-glass path: with the tailnet
// unavailable and the firewall opened, codebox's own commands could not
// connect, because they only ever dialled the tailnet name.
func TestSSH_PublicConnectsToTheIP(t *testing.T) {
	env := newTestEnvWithBox(t)

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		t.Error("--public looked the box up on the tailnet")

		return tailnet.Peer{}, tailnet.ErrNotRunning
	})

	if err := env.run("ssh", "mybox", "--manual", "--public"); err != nil {
		t.Fatalf("ssh --manual --public: %v", err)
	}

	if !strings.Contains(env.out.String(), "dev@192.0.2.1") {
		t.Errorf("output = %q, want the public IP", env.out)
	}
}

func TestSSH_PublicWaitsOnTheIP(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)
	box := newProbeBox(t, env)
	box.IP = "127.0.0.1"
	env.writeBox(t, box)

	keyPath := sshkey.PrivateKeyPath(datadir.SSHDir(env.dataDir, box.Name))
	cmd := env.root
	cmd.SetContext(context.Background())

	host, err := connectAddress(cmd, box, keyPath, 5*time.Second, true, discardLog())
	if err != nil {
		t.Fatalf("connectAddress: %v", err)
	}

	if host != "127.0.0.1" {
		t.Errorf("host = %q, want the public IP", host)
	}
}

func TestFirewallAllow_SuggestsPublicSSH(t *testing.T) {
	env, _ := newFirewallEnv(t)

	box := tailnetBox(state.StatusUp)
	env.writeBox(t, box)

	if err := env.run("firewall", "allow", "mybox", "203.0.113.7"); err != nil {
		t.Fatalf("firewall allow: %v", err)
	}

	if !strings.Contains(env.out.String(), "codebox ssh mybox --public") {
		t.Errorf("output = %q, want it to say how to connect", env.out)
	}
}

func TestLogoutTailnetOverSSH_UsesTheExitStatusWhenItArrives(t *testing.T) {
	env := newTestEnvWithBox(t)
	st := loadState(t, env, "mybox")

	sshDir := datadir.SSHDir(env.dataDir, "mybox")
	srv := startSSHServer(t, sshDir)
	st.SSHPort = srv.port

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		return tailnet.Peer{Address: "127.0.0.1"}, nil
	})

	if err := logoutTailnetOverSSH(context.Background(), st, sshkey.PrivateKeyPath(sshDir), discardLog()); err != nil {
		t.Fatalf("logoutTailnetOverSSH: %v", err)
	}

	if got := srv.Commands(); len(got) != 1 || got[0] != "sudo tailscale logout" {
		t.Errorf("commands run = %v, want a single 'sudo tailscale logout'", got)
	}
}

// stubLogout records calls to logoutTailnet for the duration of a test.
func stubLogout(t *testing.T, err error, onCall func()) *atomic.Int32 {
	t.Helper()

	var calls atomic.Int32

	orig := logoutTailnet
	logoutTailnet = func(context.Context, *state.Box, string, *slog.Logger) error {
		calls.Add(1)

		if onCall != nil {
			onCall()
		}

		return err
	}

	t.Cleanup(func() { logoutTailnet = orig })

	return &calls
}

// TestRm_LeavesTheTailnetFirst covers the stale machine a deleted box left on
// the tailnet, which held its name so a new box of the same name joined as
// codebox-<name>-1.
func TestRm_LeavesTheTailnetFirst(t *testing.T) {
	env := newTestEnvWithBox(t)

	calls := stubLogout(t, nil, func() {
		if env.provider.deleteCalls != 0 {
			t.Error("the box was deleted before it left the tailnet")
		}
	})

	if err := env.run("rm", "mybox", "--yes"); err != nil {
		t.Fatalf("rm: %v", err)
	}

	if calls.Load() != 1 {
		t.Errorf("logout called %d times, want once", calls.Load())
	}
}

func TestRm_SkipsTheTailnetWhenItCannotApply(t *testing.T) {
	for name, box := range map[string]func() *state.Box{
		"stopped box": func() *state.Box { return tailnetBox(state.StatusDown) },
		"public box": func() *state.Box {
			b := tailnetBox(state.StatusUp)
			b.Network = state.NetworkPublic

			return b
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			writeExistingBox(t, env, box())

			calls := stubLogout(t, nil, nil)

			if err := env.run("rm", "mybox", "--yes"); err != nil {
				t.Fatalf("rm: %v", err)
			}

			if calls.Load() != 0 {
				t.Error("tried to log a box out of a tailnet it is not on")
			}
		})
	}
}

// TestRm_SkipsTheTailnetForABoxStoppedOutOfBand covers a box recorded as up
// that was stopped from the cloud console: there is nothing to log out, and
// trying would only wait out an SSH timeout.
func TestRm_SkipsTheTailnetForABoxStoppedOutOfBand(t *testing.T) {
	env := newTestEnvWithBox(t)
	env.provider.liveStatus = state.StatusDown

	calls := stubLogout(t, nil, nil)

	if err := env.run("rm", "mybox", "--yes"); err != nil {
		t.Fatalf("rm: %v", err)
	}

	if calls.Load() != 0 {
		t.Error("tried to log out a box that is not running")
	}

	if env.provider.deleteCalls != 1 {
		t.Error("the box was not deleted")
	}
}

func TestRm_LogoutFailureDoesNotBlockDeletion(t *testing.T) {
	env := newTestEnvWithBox(t)
	stubLogout(t, errors.New("connection refused"), nil)

	if err := env.run("rm", "mybox", "--yes"); err != nil {
		t.Fatalf("rm: %v", err)
	}

	if env.provider.deleteCalls != 1 {
		t.Error("the box was not deleted")
	}
}

func TestUp_RecreateLeavesTheTailnetFirst(t *testing.T) {
	env := newTestEnvWithBox(t)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	calls := stubLogout(t, nil, func() {
		if env.provider.destroyVMCalls != 0 {
			t.Error("the VM was destroyed before it left the tailnet")
		}
	})

	if err := env.run("up", "mybox", "--recreate", "--yes", "--wait", "0"); err != nil {
		t.Fatalf("up --recreate: %v", err)
	}

	if calls.Load() != 1 {
		t.Errorf("logout called %d times, want once", calls.Load())
	}
}

// fastLogout shortens the logout timing for the duration of a test.
func fastLogout(t *testing.T) {
	t.Helper()

	reply, wait, poll := logoutReplyWait, logoutConfirmWait, logoutConfirmPoll
	logoutReplyWait, logoutConfirmWait, logoutConfirmPoll = 50*time.Millisecond, time.Second, 10*time.Millisecond

	t.Cleanup(func() { logoutReplyWait, logoutConfirmWait, logoutConfirmPoll = reply, wait, poll })
}

// logoutBox seeds a running tailnet box with an SSH server and returns the
// box, its key path and the server.
func logoutBox(t *testing.T) (*state.Box, string, *testSSHServer) {
	t.Helper()

	env := newTestEnvWithBox(t)
	st := loadState(t, env, "mybox")
	sshDir := datadir.SSHDir(env.dataDir, "mybox")
	srv := startSSHServer(t, sshDir)
	st.SSHPort = srv.port

	return st, sshkey.PrivateKeyPath(sshDir), srv
}

// TestLogoutTailnetOverSSH_ConfirmsALogoutThatCutsTheConnection is the usual
// case: logging out removes the tailnet address the session runs over, so no
// exit status ever arrives. Waiting for one made every 'rm' of a tailnet box
// wait out its timeout and then report a failure.
func TestLogoutTailnetOverSSH_ConfirmsALogoutThatCutsTheConnection(t *testing.T) {
	fastLogout(t)

	st, keyPath, srv := logoutBox(t)
	srv.hang = true

	var lookups atomic.Int32

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		if lookups.Add(1) == 1 {
			return tailnet.Peer{Address: "127.0.0.1"}, nil
		}

		return tailnet.Peer{}, tailnet.ErrPeerNotOnline
	})

	start := time.Now()

	if err := logoutTailnetOverSSH(context.Background(), st, keyPath, discardLog()); err != nil {
		t.Fatalf("logoutTailnetOverSSH: %v", err)
	}

	if time.Since(start) > 5*time.Second {
		t.Error("the logout waited out a reply that could not arrive")
	}
}

func TestLogoutTailnetOverSSH_ReportsAFailedCommand(t *testing.T) {
	fastLogout(t)

	st, keyPath, srv := logoutBox(t)
	srv.exitStatus = 1

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		return tailnet.Peer{Address: "127.0.0.1"}, nil
	})

	if err := logoutTailnetOverSSH(context.Background(), st, keyPath, discardLog()); err == nil {
		t.Error("a failed 'tailscale logout' was reported as success")
	}
}

func TestLogoutTailnetOverSSH_ReportsABoxStillOnline(t *testing.T) {
	fastLogout(t)

	st, keyPath, srv := logoutBox(t)
	srv.hang = true

	stubTailnet(t, func(context.Context, string) (tailnet.Peer, error) {
		return tailnet.Peer{Address: "127.0.0.1"}, nil
	})

	err := logoutTailnetOverSSH(context.Background(), st, keyPath, discardLog())
	if err == nil || !strings.Contains(err.Error(), "still online") {
		t.Errorf("error = %v, want the box reported still online", err)
	}
}

// TestRm_KeepsTheTailnetWhenTheProviderIsUnreachable covers a missing API
// token: the box was logged out of the tailnet, the deletion then failed, and
// the running box could no longer be reached at all.
func TestRm_KeepsTheTailnetWhenTheProviderIsUnreachable(t *testing.T) {
	env := newTestEnvWithBox(t)
	env.provider.err = errFakeProvider

	calls := stubLogout(t, nil, nil)

	if err := env.run("rm", "mybox", "--yes"); err == nil {
		t.Fatal("rm succeeded although the provider failed")
	}

	if calls.Load() != 0 {
		t.Error("the box left the tailnet although it could not be deleted")
	}
}
