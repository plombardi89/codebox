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
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// testSSHServer is an SSH server on 127.0.0.1 that accepts one key pair and
// records the commands it is asked to run.
type testSSHServer struct {
	port int

	// hostKey is the host key the server presents.
	hostKey ssh.PublicKey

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

// startSSHServer runs an SSH server that accepts the key pair in sshDir and
// presents a host key of its own.
func startSSHServer(t *testing.T, sshDir string) *testSSHServer {
	t.Helper()

	return startSSHServerWithHostKey(t, sshDir, newHostKey(t))
}

// startSSHServerWithHostKey runs an SSH server that accepts the key pair in
// sshDir and presents hostKey: another VM with the same key, as after a
// rebuild, or something else answering in the box's place.
func startSSHServerWithHostKey(t *testing.T, sshDir string, hostKey ssh.Signer) *testSSHServer {
	t.Helper()

	pubBytes, err := os.ReadFile(sshkey.PublicKeyPath(sshDir))
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	authorized, _, _, _, err := ssh.ParseAuthorizedKey(pubBytes)
	if err != nil {
		t.Fatalf("parsing public key: %v", err)
	}

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), authorized.Marshal()) {
				return &ssh.Permissions{}, nil
			}

			return nil, errors.New("unauthorized")
		},
	}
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

	srv := &testSSHServer{port: tcpAddr.Port, hostKey: hostKey.PublicKey()}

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
func stubTailnet(t *testing.T, fn func(ctx context.Context, hostname string) (string, error)) {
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

	return newProbeBoxWithHostKey(t, env, newHostKey(t))
}

// newProbeBoxWithHostKey is newProbeBox with an SSH server that presents
// hostKey.
func newProbeBoxWithHostKey(t *testing.T, env *testEnv, hostKey ssh.Signer) *state.Box {
	t.Helper()

	box := tailnetBox(state.StatusUp)
	writeExistingBox(t, env, box)

	box.SSHPort = startSSHServerWithHostKey(t, datadir.SSHDir(env.dataDir, box.Name), hostKey).port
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
	hostKeys := hostkey.NewVerifier(datadir.SSHDir(env.dataDir, box.Name), box.Name)

	host, err := waitForSSH(context.Background(), io.Discard, keyPath, hostKeys, box.SSHPort, 5*time.Second,
		discardLog(), address)
	if err != nil {
		t.Fatalf("waitForSSH: %v", err)
	}

	if host != "127.0.0.1" || calls.Load() < 3 {
		t.Errorf("host = %q after %d lookups, want 127.0.0.1 after retrying", host, calls.Load())
	}
}

func TestWaitForSSH_StopsOnCancellation(t *testing.T) {
	sshDir := datadir.SSHDir(newTestEnvWithBox(t).dataDir, "mybox")

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err := waitForSSH(ctx, io.Discard, sshkey.PrivateKeyPath(sshDir), hostkey.NewVerifier(sshDir, "mybox"), 2222,
		time.Hour, discardLog(), func(context.Context) (string, error) { return "", tailnet.ErrPeerNotOnline })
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

	stubTailnet(t, func(context.Context, string) (string, error) {
		if unlock, err := state.LockBox(env.dataDir, "mybox"); err == nil {
			lockFree.Store(true)

			_ = unlock()
		}

		return "127.0.0.1", nil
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

	// The alias is made reachable from ~/.ssh/config -- the test's own.
	userConfig, err := os.ReadFile(filepath.Join(env.home, ".ssh", "config"))
	if err != nil || !strings.Contains(string(userConfig), sshconfig.ConfigPath(env.dataDir)) {
		t.Errorf("~/.ssh/config = (%q, %v), want it to include the data directory's ssh_config", userConfig, err)
	}

	if config, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); !strings.Contains(string(config), "HostName 127.0.0.1") {
		t.Errorf("ssh_config = %q, want the alias pointed at where the box was reached", config)
	}
}

// TestUp_ReadinessDoesNotUndoAConcurrentChange covers another command
// changing the box while 'up' waits for SSH without its lock: 'rm' deleting
// it, or 'up --recreate' replacing its VM. Once the wait ends, what this 'up'
// learnt is about a VM that is gone; recording it would put back an alias
// for a deleted box, or the old VM's tailnet name on the new one.
func TestUp_ReadinessDoesNotUndoAConcurrentChange(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, env *testEnv){
		"rm": func(t *testing.T, env *testEnv) {
			t.Helper()

			if err := os.RemoveAll(filepath.Join(env.dataDir, "mybox")); err != nil {
				t.Fatalf("removing the box: %v", err)
			}
		},
		"up --recreate": func(t *testing.T, env *testEnv) {
			t.Helper()

			st := loadState(t, env, "mybox")
			st.VMID = "vm-2"
			st.TailscaleHost = ""
			env.writeBox(t, st)
		},
		"down": func(t *testing.T, env *testEnv) {
			t.Helper()

			st := loadState(t, env, "mybox")
			st.SetDown()
			env.writeBox(t, st)
		},
	} {
		t.Run(name, func(t *testing.T) {
			fastPolling(t)

			env := newTestEnv(t)
			newProbeBox(t, env)

			var once sync.Once

			stubTailnet(t, func(context.Context, string) (string, error) {
				once.Do(func() { change(t, env) })

				return "127.0.0.1", nil
			})

			if err := env.run("up", "mybox", "--wait", "5s"); err != nil {
				t.Fatalf("up: %v", err)
			}

			if st, err := state.LoadBox(env.dataDir, "mybox"); err == nil && st.TailscaleHost != "" {
				t.Errorf("TailscaleHost = %q, recorded on a box that changed during the wait", st.TailscaleHost)
			}

			// Nor is it reported as where the box is.
			if strings.Contains(env.out.String(), "127.0.0.1") || !strings.Contains(env.errOut.String(), "not recorded") {
				t.Errorf("stdout = %q, stderr = %q; want the address the old VM answered at not reported",
					env.out, env.errOut)
			}

			if config, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); strings.Contains(string(config), "Host ") {
				t.Errorf("ssh_config = %q, written for a box that changed during the wait", config)
			}

			// The key seen may be the old VM's; a rebuilt box has had its
			// pin reset, and its own key must not be refused.
			if _, err := os.Stat(hostkey.Path(datadir.SSHDir(env.dataDir, "mybox"))); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a host key was pinned for a box that changed during the wait (stat error %v)", err)
			}
		})
	}
}

// TestUp_InterruptedWaitKeepsTheTailnetName: Ctrl-C during the wait leaves
// the recorded tailnet name alone. Without it every later command would fall
// back to the public IP, which the firewall denies.
func TestUp_InterruptedWaitKeepsTheTailnetName(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)

	box := tailnetBox(state.StatusUp)
	box.TailscaleHost = "codebox-mybox-1.tail.ts.net"
	writeExistingBox(t, env, box)

	looked := make(chan struct{}, 1)

	stubTailnet(t, func(context.Context, string) (string, error) {
		select {
		case looked <- struct{}{}:
		default:
		}

		return "", tailnet.ErrPeerNotOnline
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

	stubTailnet(t, func(context.Context, string) (string, error) {
		return "", tailnet.ErrNotRunning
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

// TestSSH_Manual prints the ssh command for the address codebox would
// connect to, offering only the box's key: offering every agent key first can
// exhaust sshd's MaxAuthTries. --public is the break-glass path, for when the
// tailnet is unavailable and the firewall has been opened.
func TestSSH_Manual(t *testing.T) {
	for name, tt := range map[string]struct {
		public    bool
		addr      string
		lookupErr error
		want      string
	}{
		"resolved on the tailnet":      {addr: "codebox-mybox-1.tail.ts.net", want: "dev@codebox-mybox-1.tail.ts.net"},
		"recorded when lookup fails":   {lookupErr: tailnet.ErrNotRunning, want: "dev@codebox-mybox"},
		"public address with --public": {public: true, want: "dev@192.0.2.1"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnvWithBox(t)

			stubTailnet(t, func(context.Context, string) (string, error) {
				if tt.public {
					t.Error("--public looked the box up on the tailnet")
				}

				return tt.addr, tt.lookupErr
			})

			args := []string{"ssh", "mybox", "--manual"}
			if tt.public {
				args = append(args, "--public")
			}

			if err := env.run(args...); err != nil {
				t.Fatalf("%v: %v", args, err)
			}

			knownHosts := hostkey.Path(datadir.SSHDir(env.dataDir, "mybox"))

			for _, want := range []string{
				tt.want, "IdentitiesOnly=yes",
				// The box's own pinned key, under its alias, whatever the
				// address: quoted for ssh, which parses -o as a config
				// line, and again for the shell the command is pasted into.
				`-o 'UserKnownHostsFile="` + knownHosts + `"'`,
				"-o HostKeyAlias=codebox-mybox", "-o StrictHostKeyChecking=accept-new",
			} {
				if !strings.Contains(env.out.String(), want) {
					t.Errorf("output = %q, want %q", env.out, want)
				}
			}
		})
	}
}

func TestSSH_PublicWaitsOnTheIP(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)
	box := newProbeBox(t, env)
	box.IP = "127.0.0.1"
	env.writeBox(t, box)

	cmd := env.root
	cmd.SetContext(context.Background())

	host, err := connectAddress(cmd, env.dataDir, box, 5*time.Second, true, discardLog())
	if err != nil {
		t.Fatalf("connectAddress: %v", err)
	}

	if host != "127.0.0.1" {
		t.Errorf("host = %q, want the public IP", host)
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

// TestRm_LeavesTheTailnetOnlyWhenItCan: a box is logged out of the tailnet
// only if it is a running tailnet box that its provider can reach -- logging
// out a box that then cannot be deleted leaves it running and unreachable --
// and a failed logout never blocks the deletion.
func TestRm_LeavesTheTailnetOnlyWhenItCan(t *testing.T) {
	publicBox := tailnetBox(state.StatusUp)
	publicBox.Network = state.NetworkPublic

	for name, tt := range map[string]struct {
		box         *state.Box
		live        string
		providerErr error
		logoutErr   error
		wantLogout  bool
	}{
		"stopped box":          {box: tailnetBox(state.StatusDown)},
		"public box":           {box: publicBox},
		"stopped out of band":  {box: tailnetBox(state.StatusUp), live: state.StatusDown},
		"provider unreachable": {box: tailnetBox(state.StatusUp), providerErr: errFakeProvider},
		"logout fails": {
			box: tailnetBox(state.StatusUp), logoutErr: errors.New("connection refused"), wantLogout: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			writeExistingBox(t, env, tt.box)
			env.provider.liveStatus = tt.live
			env.provider.err = tt.providerErr

			logouts := stubLogout(t, tt.logoutErr, nil)

			err := env.run("rm", "mybox", "--yes")

			switch {
			case tt.providerErr == nil && err != nil:
				t.Errorf("rm: %v", err)
			case tt.providerErr != nil && err == nil:
				t.Error("rm succeeded although the provider failed")
			}

			if loggedOut := logouts.Load() == 1; loggedOut != tt.wantLogout {
				t.Errorf("logged out = %v, want %v", loggedOut, tt.wantLogout)
			}

			if env.provider.deleteCalls != 1 {
				t.Error("the box was not deleted")
			}
		})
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
// box, its ssh directory and the server.
func logoutBox(t *testing.T) (*state.Box, string, *testSSHServer) {
	t.Helper()

	env := newTestEnvWithBox(t)
	st := loadState(t, env, "mybox")
	sshDir := datadir.SSHDir(env.dataDir, "mybox")
	srv := startSSHServer(t, sshDir)
	st.SSHPort = srv.port

	return st, sshDir, srv
}

// TestLogoutTailnetOverSSH runs 'tailscale logout' on the box. Logging out
// usually removes the tailnet address the session runs over, so no exit
// status arrives; the logout is then confirmed by the box leaving the
// tailnet.
func TestLogoutTailnetOverSSH(t *testing.T) {
	for name, tt := range map[string]struct {
		hang       bool
		exitStatus uint32
		leaves     bool
		wantErr    string
	}{
		"exit status arrives":        {},
		"connection cut, box leaves": {hang: true, leaves: true},
		"command fails":              {exitStatus: 1, wantErr: "'tailscale logout' failed"},
		"box still online":           {hang: true, wantErr: "still online"},
	} {
		t.Run(name, func(t *testing.T) {
			fastLogout(t)

			st, sshDir, srv := logoutBox(t)
			srv.hang, srv.exitStatus = tt.hang, tt.exitStatus

			var lookups atomic.Int32

			stubTailnet(t, func(context.Context, string) (string, error) {
				if lookups.Add(1) > 1 && tt.leaves {
					return "", tailnet.ErrPeerNotOnline
				}

				return "127.0.0.1", nil
			})

			err := logoutTailnetOverSSH(context.Background(), st, sshDir, discardLog())

			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("logoutTailnetOverSSH: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("error = %v, want %q", err, tt.wantErr)
			}

			if got := srv.Commands(); len(got) != 1 || got[0] != "sudo tailscale logout" {
				t.Errorf("commands run = %v, want a single 'sudo tailscale logout'", got)
			}
		})
	}
}
